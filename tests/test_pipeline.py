from unittest.mock import Mock, call

import pytest

from tether.pipeline import AppSpec, Exercise, check_refused, run
from tether.qemu import Vm
from tether.target import ERRORS_DEV, POLICY_DEV, UNUSED_DEV, Target


def test_check_refused_needs_a_denial_and_no_allowed_check():
    denied = "OK log\nDENIED check /dev/tether-check: Operation not permitted\n"
    assert check_refused(denied) == (["DENIED check /dev/tether-check: Operation not permitted"], True)
    assert check_refused("OK log\nALLOWED check /dev/tether-check\n") == ([], False)
    assert check_refused("OK log\n")[1] is False
    assert check_refused("ERR log: Operation not permitted\n") == ([], False)
    assert check_refused(denied + "ALLOWED check /dev/tether-check\n")[1] is False
    assert check_refused(denied + denied)[1] is False


def test_check_only_reads_new_output_after_the_workload(monkeypatch):
    from subprocess import CompletedProcess
    from tether.pipeline import _exercise

    workload = "not permitted\nALLOWED check old-workload-text\n"
    check = "DENIED check /dev/tether-check: Operation not permitted\n"

    class Target:
        checked = False

        def run(self, command, check=True):
            if command == "sh /tmp/check.sh":
                self.checked = True
            return CompletedProcess(command, 0)

        def cat(self, path):
            return workload + (check if self.checked else "")

    monkeypatch.setattr("tether.pipeline.time.sleep", lambda _: None)
    app = AppSpec("telemetryd", "telemetry_t", "workload.sh", "check.sh")
    remote = dict(binary="/tmp/telemetryd", workload="/tmp/workload.sh", check="/tmp/check.sh")
    assert _exercise(Target(), app, remote) == Exercise(workload, 0, workload)
    result = _exercise(Target(), app, remote, verify=True)
    assert result == Exercise(workload, 0, workload + check, 0, check)
    assert check_refused(result.check_log)[1] is True


@pytest.mark.parametrize("phase", ["open", "secure"])
@pytest.mark.parametrize("operation", ["boot", "exercise"])
def test_run_stops_vm_on_failure(tmp_path, monkeypatch, phase, operation):
    vm = Mock(spec=Vm)
    target = Mock(spec=Target)
    target.cat.return_value = "type telemetry_t; allow telemetry_t self:ability { pathspace };"
    app = AppSpec("telemetryd", "telemetry_t", "workload.sh", "check.sh")
    error = RuntimeError(f"{phase} {operation} failed")
    monkeypatch.setattr("tether.pipeline._deploy", Mock())
    exercise = Mock(return_value=Exercise("", 0, ""))
    monkeypatch.setattr("tether.pipeline._exercise", exercise)
    monkeypatch.setattr("tether.pipeline.compile_policy", Mock())
    operation_mock = vm.boot if operation == "boot" else exercise
    operation_mock.side_effect = (
        [error] if phase == "open" else [operation_mock.return_value, error]
    )

    with pytest.raises(RuntimeError) as caught:
        run(vm, target, app, [], tmp_path)

    assert caught.value is error
    expected = [call.build("open"), call.boot(target), call.stop()]
    if phase == "secure":
        expected += [call.build("secure", str(tmp_path / "system.secpol")), call.boot(target),
                     call.stop()]
    assert vm.mock_calls == expected


def test_run_keeps_workload_log_drift_separate_from_a_recorded_denial(tmp_path, monkeypatch):
    import json

    vm = Mock(spec=Vm)
    target = Mock(spec=Target)
    target.cat.side_effect = {
        POLICY_DEV: "type telemetry_t; allow telemetry_t self:ability { pathspace };",
        UNUSED_DEV: "",
        ERRORS_DEV: "",
    }.__getitem__
    app = AppSpec("telemetryd", "telemetry_t", "workload.sh", "check.sh")
    denial = "DENIED check /dev/tether-check: Operation not permitted\n"
    monkeypatch.setattr("tether.pipeline._deploy", Mock())
    monkeypatch.setattr("tether.pipeline.compile_policy", Mock())
    monkeypatch.setattr("tether.pipeline._exercise", Mock(side_effect=[
        Exercise("observed\n", 0, "observed\n"),
        Exercise("enforced\n", 0, "enforced\n" + denial, 0, denial),
    ]))

    result = run(vm, target, app, [], tmp_path)
    data = json.loads((tmp_path / "run.json").read_text())
    assert result.verification == "denial-recorded"
    assert data["workload_log_comparison"] == "different"
    assert data["enforced_workload_log"] == "enforced\n"
    assert data["sandboxed_log"] == "enforced\n" + denial


def test_run_stops_before_enforcing_if_the_unused_policy_cannot_be_read(tmp_path, monkeypatch):
    vm = Mock(spec=Vm)
    target = Mock(spec=Target)
    target.cat.side_effect = ["type telemetry_t;", RuntimeError(f"cannot read {UNUSED_DEV}")]
    app = AppSpec("telemetryd", "telemetry_t", "workload.sh", "check.sh")
    monkeypatch.setattr("tether.pipeline._deploy", Mock())
    monkeypatch.setattr("tether.pipeline._exercise", Mock())
    compile_policy = Mock()
    monkeypatch.setattr("tether.pipeline.compile_policy", compile_policy)

    with pytest.raises(RuntimeError, match=f"cannot read {UNUSED_DEV}"):
        run(vm, target, app, [], tmp_path)

    assert vm.mock_calls == [call.build("open"), call.boot(target), call.stop()]
    compile_policy.assert_not_called()
