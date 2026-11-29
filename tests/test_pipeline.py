from tether.pipeline import check_refused


def test_check_refused_needs_a_denial_and_no_allowed_check():
    denied = "OK log\nDENIED check /dev/tether-check: Operation not permitted\n"
    assert check_refused(denied) == (["DENIED check /dev/tether-check: Operation not permitted"], True)
    assert check_refused("OK log\nALLOWED check /dev/tether-check\n") == ([], False)
    assert check_refused("OK log\n")[1] is False
