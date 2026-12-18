"""So lệch trạng thái cấu hình (helper 1.5.0, section state)."""
from pathlib import Path

from secaudit import statedrift as sd

CONF = sd.load_conf()
MD5A, MD5B = "a" * 32, "b" * 32


def raw(lines, extra=""):
    body = "\n".join(lines)
    return (f"@@SECAUDIT-BEGIN meta@@\nhelper_version=1.5.0\n@@SECAUDIT-END meta rc=0@@\n{extra}"
            f"@@SECAUDIT-BEGIN state@@\n{body}\n@@SECAUDIT-END state rc=0@@\n@@SECAUDIT-DONE@@\n")


BASE = [
    f"H 644 root root 120 {MD5A} /etc/pam.d/common-password",
    f"H 644 root root 50 {MD5A} /etc/default/aide",
    f"H 644 root root 10 {MD5A} /etc/ld.so.cache",
    "P directory 1777 root root /tmp",
    "P regular_file 640 syslog adm /var/log/syslog",
    "C /etc/pam.d/common-password|password requisite pam_pwhistory.so remember=24 use_authtok",
    "C /etc/default/aide|SILENTREPORTS=no",
]


def test_parse_and_missing_section():
    st = sd.state_from_raw(raw(BASE))
    assert st["files"]["/etc/pam.d/common-password"][4] == MD5A
    assert st["perms"]["/tmp"] == ["directory", "1777", "root", "root"]
    assert st["conf"]["/etc/default/aide"] == ["SILENTREPORTS=no"]
    old = "@@SECAUDIT-BEGIN meta@@\nhelper_version=1.4.0\n@@SECAUDIT-END meta rc=0@@\n@@SECAUDIT-DONE@@\n"
    assert sd.state_from_raw(old) is None          # helper cũ: bỏ qua, không lỗi


def test_unreadable_file_has_empty_md5():
    st = sd.parse_state(["H 600 root root 0  /etc/x y"])
    assert st["files"]["/etc/x y"][4] == ""


def test_self_diff_lines_perms_and_ignore(tmp_path):
    ref = sd.state_from_raw(raw(BASE))
    cur_lines = [l.replace(MD5A, MD5B) if ("common-password" in l or "aide" in l or "ld.so" in l) else l for l in BASE]
    cur_lines = [l.replace(" use_authtok", "").replace("SILENTREPORTS=no", "SILENTREPORTS=yes")
                 .replace("1777 root root /tmp", "777 root root /tmp") for l in cur_lines]
    cur_lines.append(f"H 440 root root 30 {MD5A} /etc/sudoers.d/continued")
    cur = sd.state_from_raw(raw(cur_lines))
    sd.save_ref("h1", ref, "R1", tmp_path)
    d = sd.compute("h1", cur, CONF, tmp_path)["self"]
    by = {x["path"]: x for x in d["items"]}
    assert "/etc/ld.so.cache" not in by and d["ignored"] == 1
    pam = by["/etc/pam.d/common-password"]
    assert pam["severity"] == "high" and pam["removed_lines"] and pam["added_lines"]
    assert by["/etc/default/aide"]["added_lines"] == ["SILENTREPORTS=yes"]
    assert by["/tmp"]["severity"] == "high" and "1777" in by["/tmp"]["detail"]
    assert by["/etc/sudoers.d/continued"]["change"] == "added"
    assert d["items"][0]["severity"] == "high" and d["items"][0]["id"] == "DRIFT-001"


def test_comment_only_change_is_low(tmp_path):
    ref = sd.state_from_raw(raw(BASE))
    cur = sd.state_from_raw(raw([l.replace(MD5A, MD5B) if "aide" in l else l for l in BASE]))
    sd.save_ref("h2", ref, "R1", tmp_path)
    it = sd.compute("h2", cur, CONF, tmp_path)["self"]["items"]
    assert len(it) == 1 and it[0]["severity"] == "low"


def test_golden_missing_lines(tmp_path):
    gold = sd.state_from_raw(raw(BASE))
    sd.save_ref("golden-01", gold, "G1", tmp_path)
    cur = sd.state_from_raw(raw([l for l in BASE if "use_authtok" not in l]))
    g = sd.compute("web-x", cur, CONF, tmp_path)["golden"]
    assert g["items"][0]["path"] == "/etc/pam.d/common-password"
    assert g["items"][0]["change"] == "missing_vs_golden"


def test_no_reference_returns_none(tmp_path):
    assert sd.compute("h3", sd.state_from_raw(raw(BASE)), CONF, tmp_path) is None


def test_no_change_no_items(tmp_path):
    st = sd.state_from_raw(raw(BASE))
    sd.save_ref("h4", st, "R1", tmp_path)
    assert sd.compute("h4", st, CONF, tmp_path)["self"]["total"] == 0


def test_helper_has_state_section_and_redaction():
    sh = (Path(sd.__file__).parent / "helper" / "collect.sh").read_text(encoding="utf-8")
    assert "section state" in sh and 'HELPER_VERSION="1.5.0"' in sh
    assert "<che>" in sh and "/etc/shadow" not in sh.split("c_state()")[1].split("c_lynis()")[0]
