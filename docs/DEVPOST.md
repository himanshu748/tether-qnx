# Tether Devpost submission draft

**Tagline** Turn an observed QNX workload into a reviewable, least-privilege policy and check it on a secure QNX boot.

**Category** Developer Tooling & Host Tools

## Inspiration

Embedded teams have to keep process abilities, channel connections, and path
attachments aligned with their applications as they change. Tether gives a
QNX developer a reviewable starting point based on the normal workload they
actually exercised.

## What it does

Tether is a host-based pipeline for QNX 8.0 targets:

```
observe ──► tighten ──► enforce ──► verify ──► report
```

1. **Observe:** boots QNX 8.0 in QEMU with `--secpol=open` and runs your app under `secpolgenerate`, recording the abilities, channels and path attachments it really uses.
2. **Tighten:** computes a least-privilege policy for that one type — everything unobserved is removed.
3. **Enforce:** recompiles the policy (`secpolcompile`) and reboots QNX with `--secpol=secure`.
4. **Verify** reruns the app's normal workload under the policy, then sends one
   fixed permission check the workload never used: setting up a test resource
   manager at `/dev/tether-check`.
5. **Report** writes `report.html` and `run.json`. A passing run requires
   a zero workload exit code in both boots and QNX refusing the check.

The [report](https://tether-qnx.vercel.app/report.html) shows
`telemetryd` with three granted abilities, 26 entries withheld from Tether's
reference list, workload exit code 0 on both boots, and one denial:
`DENIED check /dev/tether-check: Operation not permitted`. Five
normal-workload lines match across the two output logs.

## How we built it

The Python CLI drives an x86-64 QEMU target over SSH. The QNX SDP 8.0
toolchain builds the demo service with `qcc`. The host can also narrow a
previously exported policy offline.

## Evidence of the QNX connection

Tether reads QNX 8.0 `secpolgenerate` output, narrows rules for a chosen
process type, compiles the policy with `secpolcompile`, and builds a secure
QNX image. The [build and run guide](../README.md#use) names the target and
toolchain.

The report embeds the policy, grants, withheld entries, both output logs, both
workload exit codes and the denial from one `tether run` on QNX 8.0 in QEMU.
Host tests cover the parser, narrowing and verdict logic.

The [offline policy diff](../README.md#try-the-policy-diff-offline) gives
reviewers a runnable synthetic input for the narrowing stage on Python 3.10
or newer.

## Judge evidence

| Path | What it verifies | Scope |
| --- | --- | --- |
| [QNX report](https://tether-qnx.vercel.app/report.html) | The recorded grants, withheld reference-list entries, both workload exit codes and the refused check. | Target output from one run. The five normal output lines appear in both logs. |
| [Offline policy diff](../README.md#try-the-policy-diff-offline) | A repeatable policy narrowing step and the exported grants and withheld list. | Host execution with synthetic policy inputs. |
| [QNX build guide](../README.md#use) | Where to build and run against the QNX 8.0 x86-64 target. | Requires a QNX SDP 8.0 and QEMU host. |

Open the [report](https://tether-qnx.vercel.app/report.html) and use
the browser's **Save page as** command to keep the self-contained HTML offline.

## Challenges

- The parser has to preserve the parts of the emitted policy that remain
  relevant to the narrowed application type.
- Anything the workload doesn't exercise is denied later: designing workloads that cover legitimate behaviour is the real usability problem of least-privilege, and Tether surfaces it instead of hiding it.

## Accomplishments

The report puts the generated policy, normal-workload evidence and recorded
denials next to each other, so a reviewer can trace the effect of narrowing
the application's abilities.

## What's next

Multi-type policies and automated review of generated policy diffs.

## Built with

`python` `qnx` `qnx-8.0` `security` `secpol` `least-privilege` `qemu` `embedded`

## Links

- Repository: https://github.com/himanshu748/tether-qnx
- Rendered report: https://tether-qnx.vercel.app/report.html
- Devpost project: https://devpost.com/software/tether-rnav8q (draft)
- Video: captioned screen recording, awaiting approval before upload

## Video shot list

| Time | Show |
| --- | --- |
| 0:00–0:15 | Landing page: what Tether does. |
| 0:15–1:30 | `tether run` on QNX 8.0 in QEMU: observe, tighten, enforce, verify. |
| 1:30–1:50 | The generated policy and the refused check in the terminal. |
| 1:50–2:30 | The report: grants, withheld abilities, both exit codes, the denial. |
