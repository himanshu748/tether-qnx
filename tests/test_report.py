import json
import re
from pathlib import Path

import pytest

from tether.explorer import recorded_check
from tether.recorded_explorer import render_archived_explorer
from tether.report import Run, render


def test_judge_replay_matches_the_archived_qnx_run():
    root = Path(__file__).resolve().parents[1]
    report = (root / "web/report.html").read_text()
    page = render_archived_explorer(report)
    assert page == (root / "web/policy-replay.html").read_text()
    assert "Recorded denial found" in page
    assert "DENIED check /dev/tether-check: Operation not permitted" in page
    assert "Observed / enforced workload exit codes: 0, 0" in page
    assert "pipe_t" in page
    assert "Replay only. No new QNX boot or permission check ran." in page


def test_a_denial_claim_without_the_recorded_log_line_is_unconfirmed():
    run = Run(app="service", type_name="service_t", observed_workload_exit=0,
              enforced_workload_exit=0, blocked=True, denials=["DENIED check"])
    assert "Recorded denial not confirmed" in recorded_check(run)
from tether.tighten import Grant


def test_render_embeds_run_safely():
    run = Run(app="telemetryd", type_name="telemetry_t", policy="type telemetry_t;</script>",
              grants=[Grant("ability", "spawn", "any", 2)], withheld=["setuid"], blocked=True)
    page = render(run)
    blob = re.search(r'id="run">(.*?)</script>', page, re.S).group(1)
    data = json.loads(blob)
    assert data["policy"].endswith("</script>") and data["grants"][0]["name"] == "spawn"
    assert "__RUN_DATA__" not in page


def test_replay_embeds_script_like_workload_snapshot_safely():
    snapshot = "<!-- <script>"
    log = "a > b & c\u2028\u2029\n" + snapshot
    page = render(Run(app="service", type_name="service_t", enforced_workload_log=log),
                  replay=True)
    blob = re.search(r'id="run">(.*?)</script>', page, re.S).group(1)
    assert json.loads(blob)["enforced_workload_log"] == log
    assert all(char not in blob for char in "<>&\u2028\u2029")
    assert all(escape in blob for escape in (r"\u003c", r"\u003e", r"\u0026", r"\u2028", r"\u2029"))


@pytest.mark.parametrize(
    ("observed", "enforced", "denial", "expected"),
    [
        (0, 0, True, "denial-recorded"),
        (0, 0, False, "denial-unconfirmed"),
        (1, 0, True, "workload-failed"),
        (0, 1, True, "workload-failed"),
        (None, 1, True, "workload-failed"),
        (None, None, True, "workload-unrecorded"),
    ],
)
def test_workload_status_is_required_before_passing(observed, enforced, denial, expected):
    run = Run(app="service", type_name="service_t", blocked=denial,
              observed_workload_exit=observed, enforced_workload_exit=enforced)
    encoded = json.loads(run.to_json())
    assert encoded["verification"] == expected
    assert encoded["observed_workload_exit"] == observed
    assert encoded["enforced_workload_exit"] == enforced


@pytest.mark.parametrize(
    ("observed", "enforced", "expected"),
    [
        ("OK\n", "OK\n", "match"),
        ("OK\n", "OK", "different"),
        (None, "OK\n", "unavailable"),
        ("", "", "unavailable"),
    ],
)
def test_report_embeds_workload_comparison(observed, enforced, expected):
    page = render(Run(app="service", type_name="service_t",
                      observed_workload_log=observed, enforced_workload_log=enforced))
    data = json.loads(re.search(r'id="run">(.*?)</script>', page, re.S).group(1))
    assert data["workload_log_comparison"] == expected
    assert data["observed_workload_log"] == observed
    assert data["enforced_workload_log"] == enforced
