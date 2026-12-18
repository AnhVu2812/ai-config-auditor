"""So sánh một lần quét với lần quét trước đó: lỗi mới, lỗi đã hết, điểm thay đổi.

Dùng cho kịch bản "cấu hình bị đổi" (Wazuh FIM báo một file cấu hình bảo mật vừa thay đổi -> Auditor quét lại):
người vận hành và agent cần biết chính xác lần quét này khác lần trước ở đâu. Chỉ đọc results.json của hai lần quét.
Máy không thu thập được ở một trong hai lần (máy tắt, mất kết nối) bị bỏ ra khỏi phép so sánh, để không báo nhầm
"lỗi đã hết" chỉ vì thiếu dữ liệu.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from .models import RunResult

MAX_ITEMS = 20


def _load(run: Path) -> RunResult:
    return RunResult.model_validate_json((run / "results.json").read_text(encoding="utf-8"))


def previous_run(run: Path) -> Optional[Path]:
    """Lần quét liền trước trong cùng thư mục runs/ (cùng kịch bản: thư mục kết thúc '-B' chỉ so với nhau)."""
    run = Path(run)
    is_b = run.name.endswith("-B")
    cands = sorted(p for p in run.parent.iterdir()
                   if p.is_dir() and not p.name.startswith(("_", ".")) and p.name < run.name
                   and p.name.endswith("-B") == is_b and (p / "results.json").exists())
    return cands[-1] if cands else None


def compare(prev: Path, cur: Path) -> dict[str, Any]:
    a, b = _load(prev), _load(cur)
    ha = {h.asset.id: h for h in a.hosts}
    hb = {h.asset.id: h for h in b.hosts}
    ok = lambda h: h is not None and h.collection.status in ("ok", "partial") and bool(h.results)   # noqa: E731
    common = [hid for hid in hb if ok(hb.get(hid)) and ok(ha.get(hid))]
    skipped = sorted((set(ha) | set(hb)) - set(common))

    def fails(h: Any) -> dict[str, Any]:
        return {f"{h.asset.id}:{f.rule_id}": f for f in h.findings}

    new, resolved = [], []
    for hid in common:
        fa, fb = fails(ha[hid]), fails(hb[hid])
        new += [{"id": k, "title": f.title, "band": f.risk.band if f.risk else None, "score": f.risk.score if f.risk else None}
                for k, f in fb.items() if k not in fa]
        resolved += [{"id": k, "title": f.title} for k, f in fa.items() if k not in fb]
    # Lỗi CIS Level 1 mới / đã hết (chỉ với máy có kết quả Wazuh ở cả hai lần)
    for hid in common:
        wa, wb = ha[hid].sources.get("wazuh") or {}, hb[hid].sources.get("wazuh") or {}
        if not wa.get("failed") and not wa.get("passed") or not wb.get("failed") and not wb.get("passed"):
            continue
        fa = {x["id"]: x for x in wa.get("failed", []) if x.get("level1") is not False}
        fb = {x["id"]: x for x in wb.get("failed", []) if x.get("level1") is not False}
        pa = {x["id"] for x in wa.get("passed", [])}
        pb = {x["id"] for x in wb.get("passed", [])}
        # chỉ tính check đổi trạng thái đạt <-> lỗi; check bị loại khỏi một lần (không áp dụng) không tính là thay đổi
        new += [{"id": f"{hid}:{k}", "title": f"CIS {x.get('cis')}: {x.get('title')}", "cis": x.get("cis"),
                 "policy_id": x.get("policy_id"), "band": (x.get("risk") or {}).get("band"),
                 "score": (x.get("risk") or {}).get("score")} for k, x in fb.items() if k in pa]
        resolved += [{"id": f"{hid}:{k}", "title": f"CIS {x.get('cis')}: {x.get('title')}"} for k, x in fa.items() if k in pb]
    new.sort(key=lambda x: -(x["score"] or 0))
    # Điểm tuân thủ gộp (CIS + luật bổ sung) chỉ trên các máy có ở cả hai lần quét, để thêm / bớt máy không làm đổi điểm
    from .baocao import Catalog, fleet_compliance, host_compliance
    cat = Catalog()

    def comps(r: RunResult) -> dict[str, dict[str, Any]]:
        return {h.asset.id: host_compliance(json.loads(h.model_dump_json()), cat) for h in r.hosts if h.asset.id in common}

    ca, cb = comps(a), comps(b)

    def fleet(r: RunResult, c: dict[str, dict[str, Any]]) -> Optional[float]:
        hs = [{"asset": {"id": h.asset.id, "criticality": h.asset.criticality}} for h in r.hosts if h.asset.id in c]
        return fleet_compliance(hs, c)["score"] if hs else None

    hosts = {hid: [ca[hid]["score"], cb[hid]["score"]] for hid in common if ca[hid]["score"] != cb[hid]["score"]}
    return {"previous": prev.name, "current": cur.name,
            "compliance": [fleet(a, ca), fleet(b, cb)], "compared": common,
            "new": new[:MAX_ITEMS], "resolved": resolved[:MAX_ITEMS],
            "new_total": len(new), "resolved_total": len(resolved),
            "hosts": hosts, "not_compared": sorted(skipped)}


def changes_since_previous(cur: Path) -> Optional[dict[str, Any]]:
    """compare() với lần quét liền trước, hoặc None nếu đây là lần đầu / không đọc được."""
    try:
        prev = previous_run(cur)
        return compare(prev, Path(cur)) if prev else None
    except Exception:                       # noqa: BLE001 - so sánh chỉ là thông tin thêm, không được làm hỏng lần chạy
        return None
