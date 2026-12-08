# Judge proof

Generate and test least-privilege policy for a QNX workload.

[Replay the recorded QNX denial](https://tether-qnx.vercel.app/policy-replay.html).

| Claim | Evidence | How to verify |
| --- | --- | --- |
| QNX recorded allowed actions and a denial in an enforced policy replay. | [Open evidence](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html?plain=1) | Inspect the archived QNX 8.0 QEMU report and compare its allowed and denied operations. |

**Fresh run.** A native `tether run` on `main` at `ecca0b4` was captured on 2026-12-08 in [`evidence/2026-12-08/`](https://github.com/himanshu748/tether-qnx/tree/main/evidence/2026-12-08): verdict `denial-recorded`, workload exit 0 on both boots, matching logs, one denial.

**Limits.** QEMU runs only (the 2026-12-08 run used software emulation, not KVM), not measured impact in a deployed system.
