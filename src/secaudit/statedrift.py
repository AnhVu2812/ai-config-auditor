"""So lệch trạng thái cấu hình với trạng thái chuẩn (helper 1.5.0, section "state").

Bổ sung cho luật: luật chỉ bắt được lỗi đã có người viết luật. Phần này so toàn bộ dấu vân tay tệp trong /etc,
quyền của thư mục dùng chung và nội dung các tệp cấu hình bảo mật với một trạng thái chuẩn, nên thấy được cả thay đổi
mà không luật nào kiểm tra. Có hai phép so:

* "self": so với trạng thái đã duyệt của chính máy đó (lab/state_ref/<máy>.json, lấy bằng `secaudit state-ref`).
  Mọi tệp thêm, bớt, đổi nội dung, đổi quyền, và từng dòng cấu hình thêm/bớt được liệt kê.
* "golden": so nội dung tệp cấu hình bảo mật với máy chuẩn golden-01, chỉ với tệp có trên cả hai máy: dòng thiết lập
  máy chuẩn có mà máy này thiếu. Khác biệt hợp lệ theo vai trò máy được khai báo trong rules/state_drift.yaml.

Kết quả gắn vào host.sources["state_drift"]. Không tạo phát hiện, không tính điểm: đây là danh sách thay đổi chưa phân loại
để người vận hành và agent xem xét. Máy chưa có section state (helper cũ) hoặc chưa có trạng thái chuẩn thì bỏ qua.
"""
from __future__ import annotations

import fnmatch
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from .facts import split_sections

ROOT = Path(__file__).resolve().parents[2]
REF_DIR = ROOT / "lab" / "state_ref"
CONF_FILE = ROOT / "rules" / "state_drift.yaml"
GOLDEN = "golden-01"
MAX_ITEMS = 60
MAX_LINES = 12

_H = re.compile(r"^H (\S+) (\S+) (\S+) (\d+) ([0-9a-f]{32})? ?(/.*)$")
_P = re.compile(r"^P (\S+) (\S+) (\S+) (\S+) (/.*)$")

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def parse_state(lines: list[str]) -> dict[str, Any]:
    files: dict[str, list[Any]] = {}
    perms: dict[str, list[str]] = {}
    conf: dict[str, list[str]] = {}
    for ln in lines:
        if ln.startswith("H "):
            m = _H.match(ln)
            if m:
                files[m.group(6)] = [m.group(1), m.group(2), m.group(3), int(m.group(4)), m.group(5) or ""]
        elif ln.startswith("P "):
            m = _P.match(ln)
            if m:
                perms[m.group(5)] = [m.group(1), m.group(2), m.group(3), m.group(4)]
        elif ln.startswith("C ") and "|" in ln:
            path, _, text = ln[2:].partition("|")
            conf.setdefault(path, []).append(text)
    return {"files": files, "perms": perms, "conf": conf}


def state_from_raw(raw: str) -> Optional[dict[str, Any]]:
    secs, _ = split_sections(raw)
    s = secs.get("state")
    if s is None or s.absent or s.rc != 0 or not s.lines:
        return None
    return parse_state(s.lines)


def load_conf(path: Path = CONF_FILE) -> dict[str, Any]:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except OSError:
        return {}


def _match(path: str, pats: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) for p in pats or [])


def severity(path: str, conf: dict[str, Any]) -> str:
    for sev in ("high", "medium"):
        if _match(path, (conf.get("severity") or {}).get(sev, [])):
            return sev
    return "low"


# ---------------------------------------------------------------- trạng thái chuẩn
def ref_path(host: str, ref_dir: Path = REF_DIR) -> Path:
    return ref_dir / f"{host}.json"


def save_ref(host: str, state: dict[str, Any], run_id: str, ref_dir: Path = REF_DIR) -> Path:
    ref_dir.mkdir(parents=True, exist_ok=True)
    p = ref_path(host, ref_dir)
    p.write_text(json.dumps({"host": host, "run_id": run_id,
                             "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                             "state": state}, ensure_ascii=False), encoding="utf-8")
    return p


def load_ref(host: str, ref_dir: Path = REF_DIR) -> Optional[dict[str, Any]]:
    p = ref_path(host, ref_dir)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


# ---------------------------------------------------------------- so lệch
def _line_diff(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    co, cn = Counter(old), Counter(new)
    added = list((cn - co).elements())
    removed = list((co - cn).elements())
    return added, removed


def diff_self(ref: dict[str, Any], cur: dict[str, Any], conf: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    ign = conf.get("ignore") or []
    out: list[dict[str, Any]] = []
    ignored = 0
    rf, cf = ref.get("files", {}), cur.get("files", {})
    rc, cc = ref.get("conf", {}), cur.get("conf", {})
    for path in sorted(set(rf) | set(cf)):
        if _match(path, ign):
            ignored += (rf.get(path) != cf.get(path))
            continue
        a, b = rf.get(path), cf.get(path)
        if a == b:
            continue
        item: dict[str, Any] = {"path": path, "severity": severity(path, conf)}
        if a is None:
            item.update(change="added", detail=f"tệp mới, quyền {b[0]} {b[1]}:{b[2]}")
        elif b is None:
            item.update(change="removed", detail="tệp bị xoá")
        else:
            parts = []
            if a[4] != b[4] or a[3] != b[3]:
                parts.append("nội dung đổi")
            if a[:3] != b[:3]:
                parts.append(f"quyền {a[0]} {a[1]}:{a[2]} -> {b[0]} {b[1]}:{b[2]}")
            item.update(change="modified", detail=", ".join(parts) or "đổi")
        if path in rc or path in cc:
            add, rem = _line_diff(rc.get(path, []), cc.get(path, []))
            if add or rem:
                item["added_lines"], item["removed_lines"] = add[:MAX_LINES], rem[:MAX_LINES]
            elif item.get("detail") == "nội dung đổi":
                item["detail"] = "chỉ đổi chú thích hoặc khoảng trắng"
                item["severity"] = "low"
        out.append(item)
    rp, cp = ref.get("perms", {}), cur.get("perms", {})
    for path in sorted(set(rp) | set(cp)):
        a, b = rp.get(path), cp.get(path)
        if a == b or a is None or b is None or _match(path, ign + (conf.get("ignore_perms") or [])):
            continue
        sev = "high" if (path in ("/tmp", "/var/tmp", "/dev/shm") and a[1] != b[1]) else severity(path, conf)
        if sev == "low" and path.startswith("/var/log"):
            sev = "medium"
        out.append({"path": path, "severity": sev, "change": "perm",
                    "detail": f"quyền {a[1]} {a[2]}:{a[3]} -> {b[1]} {b[2]}:{b[3]}"})
    return out, ignored


def diff_golden(gold: dict[str, Any], cur: dict[str, Any], host: str, conf: dict[str, Any]) -> list[dict[str, Any]]:
    gc, cc = gold.get("conf", {}), cur.get("conf", {})
    skip = (conf.get("golden_ignore") or {})
    pats = list(skip.get("all") or []) + list(skip.get(host) or [])
    out = []
    present = set(cc) | set(cur.get("files", {}))       # tệp có trên máy này (kể cả khi mọi dòng đều là chú thích)
    for path in sorted(set(gc) & present):
        if _match(path, pats + (conf.get("ignore") or [])):
            continue
        add, rem = _line_diff(gc[path], cc.get(path, []))
        if not rem:                       # chỉ quan tâm thiết lập máy chuẩn có mà máy này thiếu
            continue
        out.append({"path": path, "severity": severity(path, conf), "change": "missing_vs_golden",
                    "detail": f"thiếu {len(rem)} dòng thiết lập so với máy chuẩn",
                    "removed_lines": rem[:MAX_LINES], "added_lines": add[:MAX_LINES]})
    gp, cp = gold.get("perms", {}), cur.get("perms", {})
    for path in ("/tmp", "/var/tmp", "/dev/shm"):
        if path in gp and path in cp and gp[path][1] != cp[path][1]:
            out.append({"path": path, "severity": "high", "change": "perm_vs_golden",
                        "detail": f"quyền {cp[path][1]}, máy chuẩn {gp[path][1]}"})
    return out


def _finish(items: list[dict[str, Any]], prefix: str) -> list[dict[str, Any]]:
    items.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["path"]))
    for i, x in enumerate(items, 1):
        x["id"] = f"{prefix}-{i:03d}"
    return items


def compute(host: str, cur: dict[str, Any], conf: dict[str, Any], ref_dir: Path = REF_DIR) -> Optional[dict[str, Any]]:
    ref = load_ref(host, ref_dir)
    gold = load_ref(GOLDEN, ref_dir) if host != GOLDEN else None
    if ref is None and gold is None:
        return None
    res: dict[str, Any] = {"note": "Danh sách thay đổi chưa phân loại: không phải phát hiện, không tính điểm. "
                                   "Mỗi mục là một khác biệt so với trạng thái chuẩn; cần đối chiếu xem có phải lỗi."}
    if ref is not None:
        items, ignored = diff_self(ref["state"], cur, conf)
        items = _finish(items, "DRIFT")
        res["self"] = {"reference_run": ref.get("run_id"), "reference_at": ref.get("created_at"),
                       "total": len(items), "ignored": ignored,
                       "by_severity": dict(Counter(x["severity"] for x in items)), "items": items[:MAX_ITEMS]}
    if gold is not None:
        g = _finish(diff_golden(gold["state"], cur, host, conf), "GOLD")
        res["golden"] = {"reference": GOLDEN, "reference_run": gold.get("run_id"), "total": len(g),
                         "by_severity": dict(Counter(x["severity"] for x in g)), "items": g[:MAX_ITEMS]}
    return res


def attach(result: Any, run_dir: Path, ref_dir: Path = REF_DIR) -> int:
    conf = load_conf()
    n = 0
    for h in result.hosts:
        p = Path(run_dir) / "raw" / f"{h.asset.id}.out"
        if not p.exists():
            continue
        try:
            st = state_from_raw(p.read_text(encoding="utf-8"))
            if st is None:
                continue
            d = compute(h.asset.id, st, conf, ref_dir)
        except Exception as e:            # noqa: BLE001 - so lệch chỉ là thông tin thêm, không được làm hỏng lần chạy
            h.sources["state_drift"] = {"error": f"{type(e).__name__}: {e}"}
            continue
        if d is not None:
            h.sources["state_drift"] = d
            n += 1
    return n


def build_refs(run_dir: Path, run_id: str, hosts: Optional[list[str]] = None, ref_dir: Path = REF_DIR) -> list[str]:
    done = []
    for p in sorted((Path(run_dir) / "raw").glob("*.out")):
        host = p.stem
        if hosts and host not in hosts:
            continue
        st = state_from_raw(p.read_text(encoding="utf-8"))
        if st is None:
            continue
        save_ref(host, st, run_id, ref_dir)
        done.append(host)
    return done
