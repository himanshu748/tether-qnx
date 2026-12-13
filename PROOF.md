# Judge proof

Generate and test least-privilege policy for a QNX workload.

[Replay the recorded QNX denial](https://tether-qnx.vercel.app/policy-replay.html) · [Peer review findings](https://tether-qnx.vercel.app/review.html) · [Walkthrough with peer review (1:57)](https://tether-qnx.vercel.app/media/tether-walkthrough.mp4).

| Claim | Evidence | How to verify |
| --- | --- | --- |
| QNX recorded allowed actions and a denial in an enforced policy replay. | [Open evidence](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html?plain=1) | Inspect the archived QNX 8.0 QEMU report and compare its allowed and denied operations. |
| Peer review ranks unusual QNX grants across 25 observed security types without labels or cloud APIs. | [Review page](https://tether-qnx.vercel.app/review.html) · [`evidence/2026-12-08/review.json`](evidence/2026-12-08/review.json) | Run `python3 -m tether.cli review evidence/2026-12-08/observed.secpol` and confirm `pci_server_t` (`mem_peer`), `qconn_t` (`xprocess_debug`), and `sshd_t` (`gain_priv`) rank first while narrowed `telemetry_t` has 0 findings. |

**Fresh run.** A native `tether run` on `main` at `ecca0b4` was captured on 2026-12-08 in [`evidence/2026-12-08/`](https://github.com/himanshu748/tether-qnx/tree/main/evidence/2026-12-08): verdict `denial-recorded`, workload exit 0 on both boots, matching logs, one denial. Host suite: 75 passing tests (`python -m pytest`).

**Limits.** QEMU runs only (the 2026-12-08 run used software emulation, not KVM), not measured impact in a deployed system. Peer review is a ranking aid for a human reviewer, not an effective-permissions audit.
