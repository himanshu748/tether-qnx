import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tether.explorer import recorded_check
from tether.recorded_explorer import render_archived_explorer
from tether.report import Run, render
from tether.tighten import Grant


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


def test_judge_criteria_link_to_local_evidence_and_state_their_limits():
    root = Path(__file__).resolve().parents[1]
    web = root / "web"
    page = (web / "index.html").read_text()
    evidence = page.split('id="judge-evidence"', 1)[1].split("</section>", 1)[0]
    cards = re.findall(r"<article.*?</article>", evidence, re.S)
    assert [re.search(r"<h3>(.*?)</h3>", card)[1] for card in cards] == [
        "Technological Implementation", "Design", "Potential Impact", "Innovation &amp; AI Creativity",
    ]
    for card in cards:
        assert "<strong>Limit:</strong>" in card
        links = [urlsplit(href) for href in re.findall(r'href="([^"]+)"', card)]
        local_links = [link for link in links if not link.scheme]
        assert local_links
        for link in local_links:
            assert f'id="{link.fragment}"' in (web / link.path).read_text()
    assert 'href="report.html#workload-logs">Compare the original workload logs' in cards[0]
    report = (web / "report.html").read_text()
    logs = report.split('id="workload-logs"', 1)[1].split("</section>", 1)[0]
    assert 'id="baseline"' in logs and 'id="sandboxed"' in logs
    readme = (root / "README.md").read_text()
    assert "[QNX criterion-by-criterion evidence map](#qnx-judging-evidence)" in readme
    assert "\n## QNX judging evidence\n" in readme


def test_a_denial_claim_without_the_recorded_log_line_is_unconfirmed():
    run = Run(app="service", type_name="service_t", observed_workload_exit=0,
              enforced_workload_exit=0, blocked=True, denials=["DENIED check"])
    assert "Recorded denial not confirmed" in recorded_check(run)


@pytest.mark.parametrize("output_kind", ["same", "symlink", "hardlink"])
def test_replay_generator_cannot_overwrite_its_archive(tmp_path, output_kind):
    archive = tmp_path / "archive.html"
    source = (Path(__file__).resolve().parents[1] / "web/report.html").read_bytes()
    archive.write_bytes(source)
    output = archive if output_kind == "same" else tmp_path / "output.html"
    if output_kind == "symlink":
        output.symlink_to(archive)
    elif output_kind == "hardlink":
        os.link(archive, output)
    result = subprocess.run(
        [sys.executable, "-m", "tether.recorded_explorer", str(archive), str(output)],
        capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "same file" in result.stderr
    assert archive.read_bytes() == source


def test_replay_matches_a_denial_at_the_workload_snapshot_boundary():
    denial = "DENIED check /dev/example: Operation not permitted"
    run = Run(app="service", type_name="service_t", observed_workload_exit=0,
              enforced_workload_exit=0, blocked=True, denials=[denial],
              enforced_workload_log="workload finished", sandboxed_log=f"workload finished{denial}\n")
    assert "Recorded denial found" in recorded_check(run)
    run.enforced_workload_log = run.sandboxed_log
    assert "Recorded denial not confirmed" in recorded_check(run)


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
