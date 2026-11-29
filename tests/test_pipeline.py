from tether.pipeline import check_refused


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
    from tether.pipeline import AppSpec, _exercise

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
    output, status, check_status, check_output = _exercise(Target(), app, remote, verify=True)
    assert (output, status, check_status) == (workload + check, 0, 0)
    assert check_output == check
    assert check_refused(check_output)[1] is True
