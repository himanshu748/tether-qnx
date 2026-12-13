import json
from pathlib import Path

from tether.cli import main
from tether.review import review, summary
from tether.secpol import parse

EVIDENCE = Path(__file__).resolve().parents[1] / "evidence" / "2026-12-08"

PEERS = """
type a_t, b_t, c_t, d_t, odd_t;
allow a_t self:ability { channel_connect pathspace prot_exec public_channel };
allow b_t self:ability { channel_connect pathspace prot_exec public_channel };
allow c_t self:ability { channel_connect pathspace prot_exec public_channel settypeid };
allow d_t self:ability { channel_connect pathspace prot_exec };
allow odd_t self:ability { channel_connect pathspace prot_exec public_channel mem_phys };
"""


def test_high_risk_grant_no_peer_holds_ranks_first():
    found = review(parse(PEERS), k=3)
    assert (found[0].type, found[0].ability) == ("odd_t", "mem_phys")
    assert found[0].score == 3.0 and found[0].peers_holding == []
    assert "map physical memory" in found[0].reason and "0 of its 3 closest peers" in found[0].reason


def test_common_grants_are_not_flagged():
    flagged = {(f.type, f.ability) for f in review(parse(PEERS), k=3)}
    assert not any(ability in {"channel_connect", "pathspace", "prot_exec"} for _, ability in flagged)


def test_ranking_is_deterministic_and_types_without_abilities_are_skipped():
    pol = parse(PEERS + "type empty_t;\nallow default_rules self:ability {};\n")
    assert [vars(f) for f in review(pol)] == [vars(f) for f in review(pol)]
    assert summary(pol)["types_compared"] == 5


def test_real_qnx_policy_ranks_cross_process_debug_and_memory_grants_first():
    pol = parse((EVIDENCE / "observed.secpol").read_text())
    top = {(f.type, f.ability) for f in review(pol)[:3]}
    assert ("qconn_t", "xprocess_debug") in top
    assert ("pci_server_t", "mem_peer") in top
    telemetry = review(pol, only="telemetry_t")
    assert telemetry == []  # the narrowed demo service holds nothing unusual for its peers


def test_saved_review_matches_the_evidence(tmp_path):
    out = tmp_path / "review.json"
    page = tmp_path / "review.html"
    assert main(["review", str(EVIDENCE / "observed.secpol"), "--json", str(out), "--html", str(page),
                 "--source", "test <src>"]) == 0
    assert json.loads(out.read_text()) == json.loads((EVIDENCE / "review.json").read_text())
    html = page.read_text()
    assert "test &lt;src&gt;" in html and "<src>" not in html
    assert "</script><script" not in html.split('id="data">', 1)[1].split("</script>", 1)[0]


def test_review_rejects_unknown_type(tmp_path):
    policy = tmp_path / "p.secpol"
    policy.write_text(PEERS)
    assert main(["review", str(policy), "--type", "missing_t"]) == 1


def test_review_rejects_zero_peers(tmp_path):
    policy = tmp_path / "p.secpol"
    policy.write_text(PEERS)
    assert main(["review", str(policy), "--k", "0"]) == 1
