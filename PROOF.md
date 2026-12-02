# Judge proof

Generate and test least-privilege policy for a QNX workload.

[Replay the recorded QNX denial](https://tether-qnx.vercel.app/policy-replay.html).

| Claim | Evidence | How to verify |
| --- | --- | --- |
| QNX recorded allowed actions and a denial in an enforced policy replay. | [Open evidence](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html?plain=1) | Inspect the archived QNX 8.0 QEMU report and compare its allowed and denied operations. |

**Limits.** One archived run, not a fresh native run or measured impact in a deployed system.
