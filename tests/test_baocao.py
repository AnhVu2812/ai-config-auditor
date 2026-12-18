"""Báo cáo lần quét: điểm tuân thủ gộp CIS + luật bổ sung (07/12/2026)."""
from secaudit.baocao import Catalog, build, cis_group, fleet_compliance, host_compliance


def _host(hid="h1", crit="high"):
    return {"asset": {"id": hid, "criticality": crit, "role": "web", "os": "Ubuntu"},
            "results": [{"rule_id": "R1", "status": "PASS", "severity": "high"},
                        {"rule_id": "R2", "status": "FAIL", "severity": "medium", "risk": {"band": "medium", "score": 6}}],
            "sources": {"wazuh": {"policies": [{"policy_id": "p"}],
                                  "passed": [{"id": "WZ-1", "severity": "low"}],
                                  "failed": [{"id": "WZ-2", "severity": "critical", "cis": "5.2.4",
                                              "risk": {"band": "high", "score": 12}, "adjusted_by": "PRIV-001"}],
                                  "cis": {"raw": 50.0, "adjustments": [{"check": "WZ-2"}], "level1": {"score": 50.0}}}}}


def test_combined_score_weights_cis_and_rules():
    c = host_compliance(_host(), Catalog({}))
    # đạt: cao 4 + thấp 1 = 5; lỗi: TB 2 + nghiêm trọng 8 = 10
    assert c["score"] == round(100 * 5 / 15, 1) and c["basis"] == "cis+rules"
    assert c["bands"]["high"] == 1 and c["bands"]["medium"] == 1 and c["cis"]["adjusted"] == 1


def test_single_rule_host_not_zero_when_cis_present():
    h = _host(); h["results"] = [{"rule_id": "W", "status": "FAIL", "severity": "medium"}]
    h["sources"]["wazuh"]["passed"] = [{"id": f"WZ-{i}", "severity": "medium"} for i in range(10, 30)]
    assert host_compliance(h, Catalog({}))["score"] > 50


def test_fleet_and_build_sections():
    hs = [_host("a", "critical"), _host("b", "low")]
    comp = {h["asset"]["id"]: host_compliance(h, Catalog({})) for h in hs}
    assert fleet_compliance(hs, comp)["score"] == comp["a"]["score"]
    d = build({"run_id": "x", "hosts": hs}, catalog={})
    assert d["matrix"] and d["roadmap"] and d["hosts"][0]["issues"] and cis_group("cis_ubuntu24-04", "5.2.4") == "accounts"


def test_firewall_choice_marks_other_utilities_not_applicable():
    from secaudit.wazuh import apply_firewall_choice
    s = {"policies": [{"policy_id": "cis_ubuntu24-04"}], "counts": {"passed": 3, "failed": 3, "not_applicable": 0},
         "passed": [{"id": "WZ-1", "cis": "4.2.1"}, {"id": "WZ-2", "cis": "4.3.1"}, {"id": "WZ-9", "cis": "5.1.1"}],
         "failed": [{"id": "WZ-3", "cis": "4.2.7"}, {"id": "WZ-4", "cis": "4.3.2"}, {"id": "WZ-5", "cis": "4.4.1.1"}],
         "cis": {"adjusted": 50.0}}
    apply_firewall_choice(s)
    assert s["firewall_choice"]["utility"] == "ufw" and s["firewall_choice"]["not_applicable"] == 3
    assert {x["cis"] for x in s["failed"]} == {"4.2.7"} and s["counts"] == {"passed": 2, "failed": 1, "not_applicable": 3}


def test_level2_failures_scored_but_not_counted_as_findings():
    h = _host()
    h["sources"]["wazuh"]["failed"].append({"id": "WZ-7", "severity": "high", "level1": False, "risk": {"band": "high", "score": 12}})
    c = host_compliance(h, Catalog({}))
    assert c["level2_failed"] == 1 and c["bands"]["high"] == 1 and c["high_plus"] == 1
    d = build({"run_id": "x", "hosts": [h]}, catalog={})
    assert any(p["phase"] == "optional" and p["items"] for p in d["roadmap"]) and d["hosts"][0]["optional"]
