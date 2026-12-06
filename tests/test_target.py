from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest

from tether.target import Target, launch_cmd


def test_ssh_argv_includes_port_and_identity():
    t = Target(port=6022, identity="/k/id")
    argv = t.ssh_argv("ls /")
    assert argv[:3] == ["ssh", "-p", "6022"]
    assert "-i" in argv and argv[argv.index("-i") + 1] == "/k/id"
    assert argv[-2:] == ["root@localhost", "ls /"]


def test_scp_argv_uses_capital_p():
    assert Target().scp_argv("a", "/b")[:3] == ["scp", "-P", "6022"]


def test_launch_runs_app_under_its_type():
    assert launch_cmd("/bin/telemetryd", "telemetry_t", "-d") == (
        "on -T telemetry_t /bin/telemetryd -d")
    assert launch_cmd("/tmp/my app", "app_t") == "on -T app_t '/tmp/my app'"


def test_cat_distinguishes_an_empty_file_from_a_read_failure(monkeypatch):
    target = Target()
    path = "/dev/secpolgenerate/unused"
    command = f"cat {path}"
    remote = Mock(side_effect=[CompletedProcess(command, 0, "", ""),
                               CompletedProcess(command, 1, "partial", "Permission denied\n")])
    monkeypatch.setattr(target, "run", remote)
    assert target.cat(path) == ""
    with pytest.raises(RuntimeError, match=f"cannot read {path} on localhost: Permission denied"):
        target.cat(path)
