"""Báo cáo đánh giá an toàn & tuân thủ cho MỘT lần quét (có hoặc không có phân tích của AI agent).

Điểm tuân thủ gộp hai nguồn trên cùng một thang trọng số theo mức độ nghiêm trọng (thấp 1, trung bình 2, cao 4,
nghiêm trọng 8):
  * các check CIS của Wazuh SCA (đã hiệu chỉnh bằng luật kiểm chứng ngầm), mức độ lấy từ danh mục 703 mục;
  * các luật bổ sung ngoài CIS của Auditor (26 luật), mức độ ghi trong từng luật.
Điểm một máy = tổng trọng số các mục đạt / tổng trọng số các mục đạt + lỗi. Điểm toàn hệ thống = trung bình có
trọng số theo mức quan trọng của tài sản (như fleet_summary).

Mọi hàm làm việc trên dict của results.json để dùng chung cho CLI, agent và web.
"""
from __future__ import annotations

import json
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path
from typing import Any, Optional

import yaml
from jinja2 import Environment, PackageLoader, select_autoescape

from .scoring import SEVERITY_WEIGHT

BANDS = ("critical", "high", "medium", "low")
BAND_VI = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp"}
CRIT_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CRIT_VI = {"low": "thấp", "medium": "trung bình", "high": "cao", "critical": "rất cao"}
EXPOSURE_VI = {"public": "Lộ ra Internet (giả lập)", "internal": "Nội bộ", "mgmt": "Vùng quản trị"}
DATA_VI = {"public": "công khai", "internal": "nội bộ", "confidential": "mật", "restricted": "hạn chế"}
STATUS_VI = {"ok": "Đầy đủ", "partial": "Thiếu một phần", "failed": "Lỗi", "skipped": "Bỏ qua"}

# Nhóm kiểm tra dùng cho ma trận: nhóm của luật Auditor + nhóm "Ghi log & giám sát" cho các check CIS mục 6 / 17.
GROUPS = OrderedDict([
    ("os_config", "Cấu hình hệ điều hành"),
    ("accounts", "Tài khoản & đặc quyền"),
    ("password_policy", "Chính sách mật khẩu"),
    ("remote_access", "Truy cập từ xa (SSH/RDP)"),
    ("services", "Dịch vụ đang chạy"),
    ("firewall", "Firewall"),
    ("open_ports", "Cổng mở"),
    ("logging", "Ghi log & giám sát"),
    ("software", "Phần mềm & bản vá"),
])
PHASES = OrderedDict([
    ("immediate", ("Ngay", "trong 24–72 giờ")),
    ("short_term", ("Ngắn hạn", "trong 2 tuần")),
    ("medium_term", ("Trung hạn", "trong 3 tháng")),
])
MONITORING = {"auditor-01", "tools-01"}
BAND_PHASE = {"critical": "immediate", "high": "short_term", "medium": "medium_term", "low": "medium_term"}


def cis_group(policy_id: str, num: Optional[str]) -> str:
    """Xếp một check CIS vào nhóm kiểm tra theo số mục của benchmark."""
    n = str(num or "")
    if "win" in (policy_id or ""):
        if n.startswith(("1.1", "1.2")):
            return "password_policy"
        if n.startswith(("2.2", "2.3.1")):
            return "accounts"
        if n.startswith("5"):
            return "services"
        if n.startswith("9"):
            return "firewall"
        if n.startswith("17"):
            return "logging"
        if n.startswith("18.10.57") or "remote desktop" in n:
            return "remote_access"
        return "os_config"
    if n.startswith("1.2"):
        return "software"
    if n.startswith("2"):
        return "services"
    if n.startswith("4"):
        return "firewall"
    if n.startswith("5.1"):
        return "remote_access"
    if n.startswith(("5.3.2", "5.3.3", "5.4.1")):
        return "password_policy"
    if n.startswith(("5.2", "5.3", "5.4.2", "7.2")):
        return "accounts"
    if n.startswith("6"):
        return "logging"
    return "os_config"


RULE_GROUP = {"remote_access": "remote_access", "logging": "logging", "patching": "software"}


def rule_group(r: dict[str, Any]) -> str:
    return RULE_GROUP.get(r.get("category") or "", r.get("group") or "os_config")


class Catalog:
    """Tra mức độ / tên tiếng Việt của một check Wazuh trong danh mục 703 mục."""

    def __init__(self, cat: Optional[dict[str, Any]] = None):
        if cat is None:
            from .wazuh import load_catalog
            try:
                cat = load_catalog()
            except Exception:
                cat = {}
        self.cat = cat or {}

    def get(self, pols: set[str], cid: str) -> dict[str, Any]:
        num = str(cid).replace("WZ-", "")
        for p in pols:
            e = (self.cat.get(p) or {}).get(num)
            if e:
                return e
        return {}


def wazuh_of(h: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Kết quả Wazuh của một máy, đã loại các check firewall không áp dụng (cả với lần quét cũ chưa xử lý bước này),
    để điểm của các lần quét so sánh được với nhau."""
    wz = (h.get("sources") or {}).get("wazuh")
    if not isinstance(wz, dict) or wz.get("present") is False:
        return None
    if "firewall_choice" in wz:
        return wz
    from .wazuh import apply_firewall_choice
    c = dict(wz, passed=list(wz.get("passed", [])), failed=list(wz.get("failed", [])), counts=dict(wz.get("counts") or {}),
             cis=dict(wz.get("cis") or {}))
    apply_firewall_choice(c)
    c.setdefault("firewall_choice", None)
    return c


def _w(sev: Optional[str]) -> int:
    return SEVERITY_WEIGHT.get(sev or "medium", 2)


def host_compliance(h: dict[str, Any], cat: Catalog) -> dict[str, Any]:
    """Điểm tuân thủ gộp của một máy (CIS + luật bổ sung) và các thành phần."""
    wz = wazuh_of(h)
    pols = {p.get("policy_id") for p in (wz or {}).get("policies", [])}
    cp = cf = 0
    np_ = nf = 0
    for kind in ("passed", "failed"):
        for c in (wz or {}).get(kind, []):
            sev = c.get("severity") or cat.get(pols, c["id"]).get("severity")
            if kind == "passed":
                cp += _w(sev); np_ += 1
            else:
                cf += _w(sev); nf += 1
    rp = rf = 0
    rnp = rnf = 0
    for r in h.get("results") or []:
        if r.get("status") == "PASS":
            rp += _w(r.get("severity")); rnp += 1
        elif r.get("status") == "FAIL":
            rf += _w(r.get("severity")); rnf += 1
    tot = cp + cf + rp + rf
    cis = (wz or {}).get("cis") or {}
    bands = Counter()
    l2 = 0
    for c in (wz or {}).get("failed", []):
        if c.get("level1") is False:
            l2 += 1                                # Level 2: tuỳ chọn, không đếm vào lỗi theo mức
        elif (c.get("risk") or {}).get("band"):
            bands[c["risk"]["band"]] += 1
    for r in h.get("results") or []:
        if r.get("status") == "FAIL" and (r.get("risk") or {}).get("band"):
            bands[r["risk"]["band"]] += 1
    mx = max([(c.get("risk") or {}).get("score", 0) for c in (wz or {}).get("failed", []) if c.get("level1") is not False]
             + [(r.get("risk") or {}).get("score", 0) for r in h.get("results") or [] if r.get("status") == "FAIL"] or [0])
    base = (h.get("sources") or {}).get("baseline")
    return {
        "score": round(100 * (cp + rp) / tot, 1) if tot else None,
        "basis": "cis+rules" if wz and (rnp + rnf) else "cis" if wz else "rules",
        "cis": {"score": round(100 * cp / (cp + cf), 1) if cp + cf else None, "passed": np_, "failed": nf,
                "raw": cis.get("raw"), "level1": (cis.get("level1") or {}).get("score"),
                "adjusted": len(cis.get("adjustments") or []), "benchmark": cis.get("benchmark"),
                "scan_end": (wz or {}).get("scan_end"), "scan_age": (wz or {}).get("scan_age_hours")} if wz else None,
        "rules": {"score": round(100 * rp / (rp + rf), 1) if rp + rf else None, "passed": rnp, "failed": rnf},
        "bands": {b: bands.get(b, 0) for b in BANDS}, "failed": sum(bands.values()), "max_risk": mx,
        "high_plus": bands.get("critical", 0) + bands.get("high", 0), "level2_failed": l2,
        "firewall": (((wz or {}).get("firewall_choice")) or {}).get("utility"),
        "baseline": {k: base.get(k) for k in ("reference", "score", "gap_count")} if isinstance(base, dict) and base.get("score") is not None else None,
    }


def fleet_compliance(hosts: list[dict[str, Any]], comp: dict[str, dict[str, Any]]) -> dict[str, Any]:
    sc = [(h, comp[h["asset"]["id"]]) for h in hosts if comp[h["asset"]["id"]]["score"] is not None]
    w = {h["asset"]["id"]: CRIT_ORDER.get(h["asset"].get("criticality"), 2) for h, _ in sc}
    tot = sum(w.values())
    bands = Counter()
    for c in comp.values():
        bands.update(c["bands"])
    base = [c["baseline"]["score"] for h, c in sc if c["baseline"] and c["baseline"].get("reference") != h["asset"]["id"]]
    return {"score": round(sum(c["score"] * w[h["asset"]["id"]] for h, c in sc) / tot, 1) if tot else None,
            "bands": {b: bands.get(b, 0) for b in BANDS}, "failed": sum(bands.values()),
            "high_plus": bands.get("critical", 0) + bands.get("high", 0),
            "level2_failed": sum(c["level2_failed"] for c in comp.values()),
            "rule_failed": sum(c["rules"]["failed"] for c in comp.values()),
            "baseline": round(sum(base) / len(base), 1) if base else None,
            "cis_checks": sum((c["cis"] or {}).get("passed", 0) + (c["cis"] or {}).get("failed", 0) for c in comp.values()),
            "rule_checks": sum(c["rules"]["passed"] + c["rules"]["failed"] for c in comp.values()),
            "adjusted": sum((c["cis"] or {}).get("adjusted", 0) for c in comp.values())}


def group_matrix(hosts: list[dict[str, Any]], cat: Catalog) -> list[dict[str, Any]]:
    """Tỉ lệ đạt (có trọng số) theo nhóm kiểm tra × máy, gộp CIS và luật bổ sung."""
    acc: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(lambda: [0, 0, 0, 0]))  # wp, wf, np, nf
    for h in hosts:
        hid = h["asset"]["id"]
        wz = wazuh_of(h) or {}
        pols = {p.get("policy_id") for p in wz.get("policies", [])}
        for kind in ("passed", "failed"):
            for c in wz.get(kind, []):
                e = cat.get(pols, c["id"])
                g = cis_group(c.get("policy_id") or next(iter(pols), ""), c.get("cis") or e.get("cis"))
                a = acc[g][hid]
                w = _w(c.get("severity") or e.get("severity"))
                if kind == "passed":
                    a[0] += w; a[2] += 1
                else:
                    a[1] += w; a[3] += 1
        for r in h.get("results") or []:
            if r.get("status") in ("PASS", "FAIL"):
                a = acc[rule_group(r)][hid]
                w = _w(r.get("severity"))
                if r["status"] == "PASS":
                    a[0] += w; a[2] += 1
                else:
                    a[1] += w; a[3] += 1
    rows = []
    for g, label in GROUPS.items():
        cells = []
        for h in hosts:
            wp, wf, np_, nf = acc[g][h["asset"]["id"]]
            cells.append({"pct": round(100 * wp / (wp + wf)) if wp + wf else None, "passed": np_, "failed": nf})
        if any(c["pct"] is not None for c in cells):
            rows.append({"group": g, "label": label, "cells": cells})
    return rows


def _policy(root: Path) -> dict[str, Any]:
    p = root / "lab" / "network_policy.yaml"
    try:
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {} if p.exists() else {}
    except Exception:
        return {}


def asset_context(hosts: list[dict[str, Any]], policy: dict[str, Any]) -> list[dict[str, Any]]:
    zones = policy.get("zones") or {}
    zone_of = {hh: z for z, v in zones.items() for hh in (v or {}).get("hosts", [])}

    def ends(v: Any) -> list[str]:
        out = []
        for x in (v if isinstance(v, list) else [v]):
            out += (zones.get(x) or {}).get("hosts", []) or [x] if x in zones else [x]
        return out

    rows = []
    for h in hosts:
        a = h["asset"]; hid = a["id"]
        inbound, outbound = [], []
        for f in policy.get("flows") or []:
            if set(ends(f.get("from"))) <= MONITORING or set(ends(f.get("to"))) <= MONITORING:
                continue                      # luồng của chính hệ thống giám sát (Auditor, Wazuh, OpenVAS)
            ports = ", ".join(map(str, f.get("ports") or []))
            src, dst = ends(f.get("from")), ends(f.get("to"))
            if hid in dst:
                inbound.append(f"{f.get('from') if not isinstance(f.get('from'), list) else ', '.join(f['from'])} → cổng {ports} ({f.get('purpose', '')})")
            if hid in src:
                outbound.append(f"→ {', '.join(x for x in dst if x != hid)} cổng {ports} ({f.get('purpose', '')})")
        rows.append({"id": hid, "address": a.get("address"), "os": a.get("os"), "role": a.get("role"),
                     "function": a.get("business_function"),
                     "zone": ((zones.get(a.get("zone") or zone_of.get(hid, "")) or {}).get("label") or a.get("zone")),
                     "exposure": EXPOSURE_VI.get(a.get("exposure"), a.get("exposure")),
                     "criticality": CRIT_VI.get(a.get("criticality"), a.get("criticality")),
                     "data": DATA_VI.get(a.get("data_classification"), a.get("data_classification")),
                     "services": a.get("services") or [], "depends_on": a.get("depends_on") or [],
                     "inbound": inbound, "outbound": outbound})
    return rows


def _remediation_index(run_dir: Optional[Path]) -> dict[str, str]:
    if not run_dir:
        return {}
    try:
        from .wazuh import load_saved
        d = load_saved(run_dir) or {}
    except Exception:
        return {}
    out = {}
    for a in (d.get("agents") or {}).values():
        for p in a.get("policies", []):
            for c in p.get("checks", []):
                if c.get("remediation") and c["id"] not in out:
                    out[c["id"]] = c["remediation"]
    return out


def _short(s: Any, n: int = 150) -> str:
    """Câu đầu của hướng dẫn khắc phục, đủ để đọc lướt."""
    t = " ".join(str(s or "").split())
    for sep in (". ", " # ", ": #"):
        i = t.find(sep)
        if 20 < i < n:
            return t[: i + 1].rstrip(" #:")
    return _clip(t, n)


def _clip(s: Any, n: int) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def host_issues(h: dict[str, Any], cat: Catalog, agent_items: dict[str, Any], agent_other: dict[str, Any],
                remed: dict[str, str]) -> list[dict[str, Any]]:
    """Mọi lỗi của một máy (luật bổ sung + CIS + OpenVAS mức cao), xếp theo rủi ro (ưu tiên đánh giá của agent)."""
    hid = h["asset"]["id"]
    out = []
    for r in h.get("results") or []:
        if r.get("status") != "FAIL":
            continue
        fid = f"{hid}:{r['rule_id']}"
        ai = agent_items.get(fid)
        risk = r.get("risk") or {}
        out.append({"fid": fid, "code": r["rule_id"], "source": "Luật bổ sung", "title": r.get("title"),
                    "actual": _clip(r.get("message"), 220), "band": (ai or {}).get("band") or risk.get("band") or "low",
                    "score": (ai["likelihood"] * ai["impact"]) if ai else risk.get("score", 0),
                    "t1_band": risk.get("band"), "agent": ai, "attack": (r.get("references") or {}).get("attack") or [],
                    "fix": (r.get("remediation") or {}).get("summary"), "fix_full": None, "commands": (r.get("remediation") or {}).get("commands")})
    wz = wazuh_of(h) or {}
    pols = {p.get("policy_id") for p in wz.get("policies", [])}
    for c in wz.get("failed", []):
        e = cat.get(pols, c["id"])
        risk = c.get("risk") or {}
        ao = agent_other.get(c["id"])
        band = (ao or {}).get("band") or risk.get("band") or "low"
        out.append({"fid": f"{hid}:{c['id']}", "code": f"CIS {c.get('cis') or e.get('cis') or ''}".strip(), "source": "CIS (Wazuh SCA)",
                    "title": e.get("title_vi") or c.get("title"), "title_en": c.get("title"),
                    "actual": _clip(c.get("evidence"), 220) if c.get("adjusted_by") else "",
                    "band": band, "score": risk.get("score", 0), "t1_band": risk.get("band"), "agent": ao,
                    "optional": c.get("level1") is False, "adjusted": c.get("adjusted_by"), "attack": c.get("attack") or e.get("attack") or [],
                    "level1": c.get("level1"), "fix": _short(remed.get(c["id"])), "fix_full": _clip(remed.get(c["id"]), 900), "commands": None})
    ov = (h.get("sources") or {}).get("openvas") or {}
    for x in ov.get("results", []):
        if x.get("threat") not in ("Critical", "High", "Medium"):
            continue
        sev = float(x.get("severity") or 0)
        band = "critical" if sev >= 9 else "high" if sev >= 7 else "medium"
        out.append({"fid": f"{hid}:{x['id']}", "code": x["id"], "source": "OpenVAS", "title": x.get("name"),
                    "actual": f"cổng {x.get('port')} · CVSS {x.get('severity')}" + (f" · {', '.join((x.get('cves') or [])[:2])}" if x.get("cves") else ""),
                    "band": band, "score": {"critical": 15, "high": 10}.get(band, 5), "t1_band": None, "agent": agent_other.get(x["id"]),
                    "attack": [], "fix": _short(x.get("solution") or x.get("summary")), "fix_full": _clip(x.get("solution") or x.get("summary"), 600), "commands": None})
    order = {b: i for i, b in enumerate(BANDS)}
    out.sort(key=lambda x: (order.get(x["band"], 9), -(x["score"] or 0), x["source"] != "Luật bổ sung", x["code"]))
    return out


def attack_summary(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Kỹ thuật ATT&CK mà các lỗi mức cao/nghiêm trọng mở ra (dùng khi chưa có phân tích của agent)."""
    c: dict[str, list[str]] = defaultdict(list)
    for it in issues:
        if it["band"] in ("critical", "high") and not it.get("optional"):
            for t in it["attack"]:
                c[t].append(it["code"])
    return [{"id": t, "n": len(v), "codes": sorted(set(v))[:6]} for t, v in sorted(c.items(), key=lambda kv: -len(kv[1]))][:8]


def tier1_roadmap(issues_by_host: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Lộ trình khi chưa có agent: gom lỗi cùng mã trên nhiều máy, chia giai đoạn theo mức rủi ro."""
    items: dict[tuple[str, str], dict[str, Any]] = {}
    optional: dict[tuple[str, str], dict[str, Any]] = {}
    for hid, iss in issues_by_host.items():
        for it in iss:
            if it.get("optional"):
                o = optional.setdefault((it["code"], it["title"]), {"code": it["code"], "title": it["title"], "band": it["band"],
                                                                    "score": it["score"], "hosts": [], "fix": it["fix"],
                                                                    "fix_full": it.get("fix_full"), "commands": None, "source": it["source"]})
                o["hosts"].append(hid)
                continue
            if it["source"] == "OpenVAS":
                key = ("OpenVAS", it["title"])
            else:
                key = (it["code"], it["title"])
            x = items.setdefault(key, {"code": it["code"], "title": it["title"], "band": it["band"], "score": it["score"],
                                       "hosts": [], "fix": it["fix"], "fix_full": it.get("fix_full"), "commands": it["commands"], "source": it["source"]})
            x["hosts"].append(hid)
            if BANDS.index(it["band"]) < BANDS.index(x["band"]):
                x["band"] = it["band"]
            x["score"] = max(x["score"], it["score"] or 0)
    phases = OrderedDict((p, []) for p in PHASES)
    for x in items.values():
        if x["band"] == "low":
            continue
        phases[BAND_PHASE[x["band"]]].append(x)
    for p in phases:
        phases[p].sort(key=lambda x: (BANDS.index(x["band"]), -x["score"], -len(x["hosts"]), x["code"]))
    out = [{"phase": p, "label": PHASES[p], "items": v} for p, v in phases.items()]
    opt = sorted(optional.values(), key=lambda x: (BANDS.index(x["band"]), -len(x["hosts"]), x["code"]))
    out.append({"phase": "optional", "label": ("Tuỳ chọn (CIS Level 2)", "khi cần mức bảo vệ cao hơn"), "items": opt})
    return out


def build(result: dict[str, Any], run_dir: Optional[Path] = None, assessment: Optional[dict[str, Any]] = None,
          root: Optional[Path] = None, catalog: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    root = root or Path(__file__).resolve().parents[2]
    cat = Catalog(catalog)
    hosts = result.get("hosts") or []
    comp = {h["asset"]["id"]: host_compliance(h, cat) for h in hosts}
    fleet = fleet_compliance(hosts, comp)
    a = assessment if assessment and assessment.get("status") == "completed" else None
    agent_items = {it["finding_id"]: it for hh in ((a or {}).get("hosts") or {}).values() for it in hh.get("findings", [])}
    agent_other: dict[str, dict[str, Any]] = defaultdict(dict)
    for hid, hh in ((a or {}).get("hosts") or {}).items():
        for o in hh.get("other_source_issues") or []:
            agent_other[hid][o.get("test_id")] = o
    remed = _remediation_index(run_dir)
    issues = {h["asset"]["id"]: host_issues(h, cat, agent_items, agent_other.get(h["asset"]["id"], {}), remed) for h in hosts}
    titles = {it["fid"]: f"{it['code']} · {it['title']}" for iss in issues.values() for it in iss}
    hosts_view = []
    for h in sorted(hosts, key=lambda x: (comp[x["asset"]["id"]]["score"] if comp[x["asset"]["id"]]["score"] is not None else 101)):
        hid = h["asset"]["id"]
        iss = issues[hid]
        lyn = (h.get("sources") or {}).get("lynis") or {}
        hosts_view.append({"lynis": {"index": lyn.get("hardening_index"), "warnings": lyn.get("warnings") or [],
                                     "suggestions": len(lyn.get("suggestions") or [])} if lyn.get("present") else None,
                           "id": hid, "asset": h["asset"], "c": comp[hid], "collection": h.get("collection") or {},
                           "issues": iss, "top": [i for i in iss if i["band"] in ("critical", "high") and not i.get("optional")],
                           "rest": [i for i in iss if i["band"] not in ("critical", "high") and not i.get("optional")],
                           "optional": [i for i in iss if i.get("optional")],
                           "attack": attack_summary(iss)})
    ag = None
    if a:
        bands = Counter(it["band"] for it in agent_items.values())
        for hh in (a.get("hosts") or {}).values():
            for o in hh.get("other_source_issues") or []:
                if o.get("band"):
                    bands[o["band"]] += 1
        ag = {"model": a.get("model"), "summary": a.get("summary"), "chains": a.get("chains") or [],
              "roadmap": a.get("roadmap") or [], "top": a.get("top_priorities") or [],
              "bands": {b: bands.get(b, 0) for b in BANDS}, "steps": a.get("steps"), "repairs": a.get("repairs"),
              "cost": (a.get("usage") or {}).get("cost_usd")}
    rm_all = tier1_roadmap(issues)
    rm = None if ag else rm_all
    return {"run_id": result.get("run_id"), "started_at": result.get("started_at"), "ruleset": result.get("ruleset") or {},
            "fleet": fleet, "hosts": hosts_view, "matrix": group_matrix(hosts, cat),
            "matrix_hosts": [h["asset"]["id"] for h in hosts], "context": asset_context(hosts, _policy(root)),
            "agent": ag, "titles": titles, "roadmap": rm,
            "tasks_urgent": sum(len(p["items"]) for p in rm_all if p["phase"] in ("immediate", "short_term")),
            "sources": sorted({s for h in hosts for s in (h.get("sources") or {}) if s in ("wazuh", "openvas", "lynis")})}


def render(result: Any, run_dir: Optional[Path] = None, assessment: Optional[dict[str, Any]] = None) -> str:
    if hasattr(result, "model_dump"):
        result = json.loads(result.model_dump_json())
    d = build(result, run_dir, assessment)
    env = Environment(loader=PackageLoader("secaudit", "templates"), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    from .report import _fmt_time
    env.filters["fmt_time"] = _fmt_time
    env.filters["attack_url"] = lambda t: "https://attack.mitre.org/techniques/" + str(t).replace(".", "/") + "/"
    return env.get_template("baocao.html.j2").render(d=d, BANDS=BANDS, BAND_VI=BAND_VI, GROUPS=GROUPS, STATUS_VI=STATUS_VI)
