"""The reference pack and its lookup (app.services.knowledge): well-formed, finds what a case mentions, and a
cited reference is checked."""
import re

from app.services import knowledge as kn


def test_pack_is_well_formed():
    ids = [e["id"] for e in kn.PACK["entries"]]
    assert len(ids) == len(set(ids)) and kn.VERSION
    kinds = {e["kind"] for e in kn.PACK["entries"]}
    assert kinds == {"tactic", "technique", "ir_phase", "benign_cause"}
    for e in kn.PACK["entries"]:
        assert e["name"] and e["text"] and e["terms"], e["id"]
        if e["kind"] == "technique":
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", e["id"]) and e["tactic"], e["id"]
            if "." in e["id"]:
                assert e["id"].split(".")[0] in kn.BY_ID, e["id"]  # a sub-technique ships with its parent


def test_retrieval_and_limits():
    got = [e["id"] for e in kn.retrieve("New inbox rule is forwarding mail to an outside address after a phishing link")]
    assert "T1114.003" in got and len([i for i in got if i.startswith("T")]) <= 3
    scan = kn.retrieve("Potential port mapping from internal source 10.20.0.15")
    assert {"T1046", "BENIGN-scan"} <= {e["id"] for e in scan}
    assert kn.retrieve("Printer is out of toner") == []
    assert not any(e["kind"] == "tactic" for e in kn.retrieve("impact on execution of the collection process"))
    text = kn.format_reference(scan)
    assert "[ref: T1046] Network Service Discovery (ATT&CK technique, Discovery)" in text and kn.VERSION in text
    assert kn.format_reference([]) == ""


def test_cited_references_are_checked():
    kev = {"kev": [{"id": "KEV-CVE-2026-1234", "kind": "kev", "name": "x", "terms": [], "text": "y"}]}
    out = kn.link_refs("Phishing [ref: T1566.002], invented [ref: T9999], done when [ref: IR-containment], "
                       "exploited [ref: KEV-CVE-2026-1234], bare [T1566] and task [T1046].",
                       {**kev, "tasks": [{"id": 1046}]})
    assert "[T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/)" in out
    assert "invented [unsourced]" in out and "(reference: Containment)" in out
    assert "[CVE-2026-1234 (CISA KEV)](https://nvd.nist.gov/vuln/detail/CVE-2026-1234)" in out
    assert "bare [T1566 Phishing](https://attack.mitre.org/techniques/T1566/)" in out
    assert "task [T1046]." in out  # the case has a task with that label: left for the task link
    assert kn.cves("see cve-2026-1234 and CVE-2026-1234") == ["CVE-2026-1234"]
