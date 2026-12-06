import json
from pathlib import Path

import pytest

from tether.cli import main
from tether.report import Run


def test_policy_explorer_compares_parsed_files_and_escapes_policy_text(tmp_path):
    observed = tmp_path / "observed"
    candidate = tmp_path / "candidate"
    html = tmp_path / "explorer.html"
    candidate.write_text(
        "type sensor_t, logger_t;\n"
        "allow sensor_t logger_t:channel connect;\n"
        "allow_attach sensor_t /dev/<demo> logger_t;\n"
    )
    observed.write_text(candidate.read_text() + "allow sensor_t self:ability { spawn };\n")
    assert main(["explore", "--policy", str(candidate), "--observed", str(observed),
                 "--type", "sensor_t", "-o", str(html)]) == 0
    result = html.read_text()
    assert "Removed <span>1</span>" in result
    assert "Retained <span>2</span>" in result
    assert "<strong>logger_t</strong>" in result and "channel: connect" in result
    assert "/dev/&lt;demo&gt;" in result and "/dev/<demo>" not in result
    assert "does not establish effective permissions or run QNX" in result
    assert main(["explore", "--policy", str(candidate), "--type", "sensor_t",
                 "-o", str(html)]) == 1
    assert html.read_text() == result


def test_policy_explorer_reads_archived_run_without_inventing_a_baseline(tmp_path):
    archive = Path(__file__).resolve().parents[1] / "web" / "report.html"
    data = archive.read_text().split('<script type="application/json" id="run">', 1)[1].split("</script>", 1)[0]
    run = tmp_path / "run.json"
    run.write_text(data)
    html = tmp_path / "explorer.html"
    assert main(["explore", "--run", str(run), "-o", str(html)]) == 0
    result = html.read_text()
    assert "telemetry_t" in result and "Candidate from saved run.json" in result
    assert "No observed policy supplied" in result


def test_policy_explorer_shows_removed_entries_when_subject_was_deleted(tmp_path):
    observed, candidate, html = (tmp_path / name for name in ("observed", "candidate", "explorer.html"))
    observed.write_text("type sensor_t;\nallow sensor_t self:ability { spawn };\n")
    candidate.write_text("type other_t;\n")
    assert main(["explore", "--policy", str(candidate), "--observed", str(observed),
                 "--type", "sensor_t", "-o", str(html)]) == 0
    result = html.read_text()
    assert "Removed <span>1</span>" in result and "spawn" in result
    assert "No parsed outgoing type references" in result
    assert main(["explore", "--policy", str(candidate), "--observed", str(observed),
                 "--type", "typo_t", "-o", str(html)]) == 1


def test_policy_explorer_resolves_ability_targets_declared_only_in_observed_policy(tmp_path):
    observed, candidate, html = (tmp_path / name for name in ("observed", "candidate", "explorer.html"))
    rule = "allow sensor_t self:ability { channel_connect:logger_t settypeid:logger_t };\n"
    observed.write_text("type sensor_t, logger_t, removed_t;\n" + rule
                        + "allow sensor_t self:ability { settypeid:removed_t };\n")
    candidate.write_text("type sensor_t;\n" + rule)
    assert main(["explore", "--policy", str(candidate), "--observed", str(observed),
                 "--type", "sensor_t", "-o", str(html)]) == 0
    result = html.read_text()
    assert "Retained <span>2</span>" in result
    assert "<strong>logger_t</strong><br>channel_connect; settypeid" in result
    assert "<strong>removed_t</strong>" not in result


def test_tighten_writes_policy_and_summary(tmp_path):
    obs = tmp_path / "policy"
    obs.write_text("type app_t;\nallow app_t self:ability { nonroot spawn };\nallow x_t self:ability { io };\n")
    out, js = tmp_path / "app.secpol", tmp_path / "app.json"
    assert main(["tighten", str(obs), "--type", "app_t", "-o", str(out), "--json", str(js)]) == 0
    assert "x_t" not in out.read_text() and "spawn" in out.read_text()
    summary = json.loads(js.read_text())
    assert "setuid" in summary["withheld"] and summary["grants"][0]["name"] == "spawn"


def test_tighten_fails_on_unknown_type(tmp_path):
    obs = tmp_path / "policy"
    obs.write_text("type a_t;\n")
    assert main(["tighten", str(obs), "--type", "nope_t"]) == 1


def test_tighten_reports_a_malformed_attach(tmp_path, capsys):
    obs = tmp_path / "policy"
    obs.write_text("type sensor_t;\nallow_attach sensor_t;\n")
    assert main(["tighten", str(obs), "--type", "sensor_t"]) == 1
    assert capsys.readouterr().err == f"Cannot read policy: {obs}: invalid allow_attach rule: allow_attach sensor_t\n"


def test_tighten_receipt_identifies_exact_removed_ranges_and_permissions(tmp_path):
    observed, unused, summary = (tmp_path / name for name in ("observed", "unused", "receipt"))
    observed.write_text(
        "type app_t, other_t;\n"
        "allow app_t self:ability { nonroot io:1-4,8-9 };\n"
        "allow app_t self:ability { io:8-9 };\n"
        "allow app_t other_t:channel { connect send };\n"
        "allow_attach app_t /dev/demo;\n"
        "allow other_t self:ability { spawn };\n"
    )
    unused.write_text(
        "allow app_t self:ability { nonroot io:8-9 };\n"
        "allow app_t other_t:channel send;\n"
        "allow_attach app_t /dev/demo;\n"
    )
    assert main(["tighten", str(observed), "--unused", str(unused),
                 "--type", "app_t", "--system", "--json", str(summary)]) == 0
    delta = json.loads(summary.read_text())["policy_delta"]
    assert delta["retained"] == [
        "allow app_t other_t:channel connect;",
        "allow app_t self:ability {\n    io:8-9\n};",
        "allow app_t self:ability {\n    nonroot\n    io:1-4\n};",
    ]
    assert delta["removed"] == [
        "allow app_t other_t:channel send;",
        "allow app_t self:ability {\n    nonroot\n    io:8-9\n};",
        "allow_attach app_t /dev/demo;",
    ]
    assert delta["added"] == []
    assert "not effective permissions or runtime evidence" in delta["scope"]


@pytest.mark.parametrize("system", [False, True])
def test_tighten_receipt_reports_selected_link_and_spawn_default(tmp_path, system):
    observed, summary, output = (tmp_path / name for name in ("observed", "receipt", "output"))
    observed.write_text(
        "type app_t, child_t;\n"
        "allow app_t self:ability { spawn };\n"
        "allow_link app_t /dev/alias /dev/actual;\n"
        "default_spawn_type app_t child_t;\n"
        "allow_link child_t /dev/other /dev/actual;\n"
    )
    args = ["tighten", str(observed), "--type", "app_t", "--json", str(summary), "-o", str(output)]
    assert main(args + (["--system"] if system else [])) == 0
    receipt = json.loads(summary.read_text())
    assert receipt["policy"] == output.read_text()
    delta = receipt["policy_delta"]
    link = "allow_link app_t /dev/alias /dev/actual;"
    spawn = "default_spawn_type app_t child_t;"
    assert link in delta["retained"] and link in output.read_text()
    assert (spawn in output.read_text()) is system
    assert spawn in delta["retained" if system else "removed"]
    assert not any("/dev/other" in entry for entry in delta["retained"] + delta["removed"])
    assert delta["added"] == []


def test_report_replays_recorded_inputs_without_trusting_derived_verdict(tmp_path, capsys):
    run = Run(app="svc", type_name="svc_t", blocked=True,
              observed_workload_exit=0, enforced_workload_exit=1)
    evidence, output = tmp_path / "run.json", tmp_path / "replay.html"
    data = json.loads(run.to_json())
    data["verification"] = "denial-recorded"
    evidence.write_text(json.dumps(data))
    args = ["report", str(evidence), "-o", str(output)]
    assert main(args) == 0
    html = output.read_text()
    assert "Replayed from a saved run.json" in html
    assert '"verification": "workload-failed"' in html
    assert main(args) == 1
    assert output.read_text() == html

    data["blocked"] = "true"
    evidence.write_text(json.dumps(data))
    invalid = tmp_path / "invalid.html"
    assert main(["report", str(evidence), "-o", str(invalid)]) == 1
    assert "blocked: expected true or false" in capsys.readouterr().err
    assert not invalid.exists()


def test_tighten_emits_type_only_policy_when_all_unused(tmp_path):
    obs, unused = tmp_path / "policy", tmp_path / "unused"
    obs.write_text("type app_t;\nallow app_t self:ability { spawn };\n")
    unused.write_text("allow app_t self:ability { spawn };\n")
    out, js = tmp_path / "app.secpol", tmp_path / "app.json"
    args = ["tighten", str(obs), "--type", "app_t", "--unused", str(unused), "-o", str(out), "--json", str(js)]
    assert main(args) == 0
    assert "type app_t;" in out.read_text() and "spawn" not in out.read_text()
    assert json.loads(js.read_text())["grants"] == []


@pytest.mark.parametrize("truncated", ["observed", "unused"])
def test_tighten_rejects_truncated_captures_before_writing(truncated, tmp_path, capsys):
    obs, unused = tmp_path / "observed", tmp_path / "unused"
    obs.write_text("type sensor_t, logger_t;\nallow sensor_t logger_t:channel connect;\n")
    unused.write_text("# No unused grants\n")
    bad_capture = tmp_path / truncated
    bad_capture.write_text(bad_capture.read_text() + "allow_attach sensor_t /dev/sensor\n")
    out, summary = tmp_path / "sensor.secpol", tmp_path / "summary.json"
    out.write_text("previous complete policy")
    args = ["tighten", str(obs), "--type", "sensor_t", "--unused", str(unused),
            "-o", str(out), "--json", str(summary)]
    assert main(args) == 1
    assert out.read_text() == "previous complete policy"
    assert not summary.exists()
    result = capsys.readouterr()
    assert result.out == ""
    assert str(bad_capture) in result.err and "policy statement must end" in result.err
