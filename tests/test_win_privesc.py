"""collect.ps1 w1.1.0: section win_privesc và luật WIN-012..WIN-015."""
import json
from pathlib import Path

from secaudit.facts import ParseContext, parse_raw
from secaudit.rules import load_ruleset

RULES = Path(__file__).resolve().parents[1] / "rules"


def _raw(privesc):
    meta = {"helper_version": "w1.1.0", "os_family": "windows", "euid": 0}
    out = [f"@@SECAUDIT-BEGIN meta@@\n{json.dumps(meta)}\n@@SECAUDIT-END meta rc=0@@",
           '@@SECAUDIT-BEGIN win_os@@\n{"caption": "Windows 10"}\n@@SECAUDIT-END win_os rc=0@@']
    if privesc is not None:
        out.append(f"@@SECAUDIT-BEGIN win_privesc@@\n{json.dumps(privesc)}\n@@SECAUDIT-END win_privesc rc=0@@")
    return "\n".join(out) + "\n@@SECAUDIT-DONE@@\n"


def _ctx():
    return ParseContext(dormant_account_days=90, now_epoch=None, supported_os={}) if "now_epoch" in ParseContext.__dataclass_fields__ \
        else ParseContext(dormant_account_days=90, supported_os={})


def test_privesc_facts():
    data = {"checked": 120, "items": [
        {"kind": "service", "name": "VulnSvc", "account": "LocalSystem", "exe": "C:\\Program Files\\Vuln App\\svc.exe",
         "unquoted": True, "exe_weak": None, "dir_weak": "BUILTIN\\Users: Modify"},
        {"kind": "task", "name": "\\Backup", "account": "SYSTEM", "exe": "C:\\Tools\\b.bat", "unquoted": False,
         "exe_weak": "Everyone: FullControl", "dir_weak": None}],
        "unattend": {"path": "C:\\Windows\\Panther\\Unattend.xml", "has_password": True, "users_readable": True}}
    st, _, _ = parse_raw(_raw(data), _ctx())
    assert len(st.get("win.privesc.unquoted_services")) == 1
    assert "Modify" in st.get("win.privesc.writable_services")[0]
    assert st.get("win.privesc.writable_tasks") and st.get("win.privesc.unattend_passwords")


def test_clean_and_old_helper():
    st, _, _ = parse_raw(_raw({"checked": 80, "items": [], "unattend": []}), _ctx())
    assert st.get("win.privesc.writable_services") == [] and st.get("win.privesc.unattend_passwords") == []
    st2, _, _ = parse_raw(_raw(None), _ctx())
    assert not st2.has("win.privesc.checked") and "win_privesc" not in st2.problems


def test_rules_loaded():
    rs = load_ruleset(RULES / "windows")
    ids = {r.id for r in rs.rules}
    assert {"WIN-012", "WIN-013", "WIN-014", "WIN-015"} <= ids
