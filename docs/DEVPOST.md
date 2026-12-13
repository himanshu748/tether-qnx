# Tether Devpost submission

**Tagline** Turn an observed QNX workload into a reviewable, least-privilege policy and check it on a secure QNX boot.

**Category** Developer Tooling & Host Tools

**Bonus prize focus:** Best Use of QNX-specific Technologies. [`pipeline.run()`](../tether/pipeline.py) observes `secpolgenerate` through the device files defined in [`target.py`](../tether/target.py), then calls [`compile_policy()` and `Vm.build()`](../tether/qemu.py) to compile the policy and boot QNX with `--secpol=secure`. On the guest, [`check_permission()`](../qnx/demo/telemetryd.c) attempts a fixed `resmgr_attach()` on `/dev/tether-check`, separate from the normal workload.

**Status** [Submitted to the QNX Global Hackathon](https://devpost.com/software/tether-rnav8q).
[Watch the 1:57 walkthrough with peer review on YouTube](https://youtu.be/ncAVdDHP8Ds) · [Earlier YouTube demo (1:40)](https://youtu.be/bvBi7DJer9o).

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
2. **Tighten:** narrows the rules for the chosen process type, dropping unused grants and preserving the other types' rules for a bootable policy.
3. **Enforce:** recompiles the policy (`secpolcompile`) and reboots QNX with `--secpol=secure`.
4. **Verify** reruns the app's normal workload under the policy, then sends one
   fixed permission check the workload never used: setting up a test resource
   manager at `/dev/tether-check`.
5. **Report** writes `report.html` and `run.json`. A passing run requires
   both workloads and the check script to exit zero, and the service to log
   one permission denial for the check.

The [archived report](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html) shows
`telemetryd` with three granted abilities, 26 entries withheld from Tether's
reference list, workload exit code 0 on both boots, and one denial:
`DENIED check /dev/tether-check: Operation not permitted`. Five
normal-workload lines match across the two output logs.

## Peer review: which grants to check first

`secpolgenerate` grants every ability a service exercised, so someone still has to audit the generated policy. `tether review` learns from the QNX-generated policy itself, with no labels, no cloud, and no API key: it compares each security type with its 5 closest peers by Jaccard similarity and scores each grant by `ability risk (1–3) × share of similarity-weighted peers that do not hold it`. On the 2026-12-08 QNX OS 8.0.0 guest policy (`evidence/2026-12-08/observed.secpol`, 25 types), it ranked `pci_server_t` (`mem_peer`, 3.0), `qconn_t` (`xprocess_debug`, 3.0), `sshd_t` (`gain_priv`, 3.0), and `io_usb_t` (`xprocess_mem_read`, 2.4) first, while the narrowed `telemetry_t` service had 0 findings ([interactive review page](https://tether-qnx.vercel.app/review.html)).

## Explore a saved policy

Open the landing page’s **Replay the recorded QNX denial** to see the archived
application log verdict alongside the app policy graph, without starting QNX.
Regenerate this self-contained page with
`python -m tether.recorded_explorer web/report.html web/policy-replay.html`.

The offline **Policy explorer** turns a saved `run.json` or policy file into a standalone HTML view of outgoing type relationships. Supply an observed policy to see retained, removed and added entries. The explorer reads saved files; it does not run QNX or verify effective permissions.

## How we built it

During the November 2–December 15, 2026 submission period, the project added the [host parser, narrowing CLI, QNX pipeline, and report on November 25](https://github.com/himanshu748/tether-qnx/commit/ca71848), then captured the fixed permission check in the [November 29 source and report snapshot](https://github.com/himanshu748/tether-qnx/tree/5312b72811a5682c724f868c0f8ee7e37e672067).

The Python CLI drives an x86-64 QEMU target over SSH. The QNX SDP 8.0
toolchain builds the demo service with `qcc`. The host can also narrow a
previously exported policy offline.

## Evidence of the QNX connection

Tether reads QNX 8.0 `secpolgenerate` output, narrows rules for a chosen
process type, compiles the policy with `secpolcompile`, and builds a secure
QNX image. The [build and run guide](../README.md#use) names the target and
toolchain.

The [report snapshot](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html) embeds the policy, grants, withheld
entries, both output logs, both workload exit codes and the denial from one
`tether run` on QNX 8.0 x86-64 in QEMU. It documents the
[archived version](https://github.com/himanshu748/tether-qnx/tree/5312b72811a5682c724f868c0f8ee7e37e672067), not a fresh run of later changes.
[Host tests](https://github.com/himanshu748/tether-qnx/tree/dbb828c38aca361da627c658402afef891a3b73b/tests) cover the parser, narrowing and verdict logic.

The [offline policy diff](../README.md#try-the-policy-diff-offline) gives
reviewers a runnable synthetic input for the narrowing stage on Python 3.10
or newer.

## What "withheld" means

The 26 withheld entries come from a fixed checklist of 28 root process-manager abilities (`ROOT_ABILITIES` in `tether/cli.py`). They are the checklist abilities missing from the generated `telemetry_t` policy; the other two, `channel_connect` and `prot_exec`, were granted. They are not permissions observed in use and then removed.

## Scope of the QNX evidence

The archived report comes from commit `5312b72` (2026-11-29). A fresh `tether run` on `main` (`ecca0b4`) was captured on 2026-12-08 (QNX SDP 8.0.0, QEMU 10.0.13, software emulation): verdict `denial-recorded`, workload exit 0 on both boots, matching logs, one denial. Raw outputs are in `evidence/2026-12-08/`. 75 host tests (`python -m pytest`) also cover the later changes, including `tether review`.

## AI assistance

Devin (Cognition) sessions wrote many of the pull requests (`devin/*` branches in the history), and OpenAI Codex assisted with report clarity and workload verification. All changes were reviewed and merged by the author. At runtime, `tether review` uses unsupervised nearest-neighbour comparison of the policy's types; no language model or network service is involved.

## Judge evidence

| [Equally weighted criterion](https://qnx.devpost.com/rules) | What to review |
| --- | --- |
| Technological Implementation | The native `secpolgenerate` → `secpolcompile` → secure boot sequence and the archived observed/enforced logs below. |
| Design | The [one-page report](https://tether-qnx.vercel.app/report.html) puts the policy, workload output, and denial together; the [browser replay](https://tether-qnx.vercel.app/policy-replay.html) needs no SDK. |
| Potential Impact | Firmware teams can start a QNX service policy review from permissions a workload actually exercised. Coverage depends on the workload; the report is not an effective-permission audit. |
| Innovation & AI Creativity | `tether review` learns from the QNX-generated policy which grants similar services rarely hold (nearest neighbours by Jaccard similarity, weighted by ability risk) and ranks them for review with plain reasons. On the 2026-12-08 QNX guest's policy it compared 25 types and put `qconn_t`'s `xprocess_debug`, `pci_server_t`'s `mem_peer` and `sshd_t`'s `gain_priv` first ([review page](https://tether-qnx.vercel.app/review.html)). The enforced rerun pairs ordinary workload checks with a separate QNX resource-manager operation that should be refused. |

| Path | What it verifies | Scope |
| --- | --- | --- |
| [Archived QNX report](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html) | The recorded grants, withheld reference-list entries, both workload exit codes and the refused check. | Target output from one run. The five normal output lines appear in both logs. |
| [Offline policy diff](../README.md#try-the-policy-diff-offline) · [Pinned inputs](https://github.com/himanshu748/tether-qnx/tree/dbb828c38aca361da627c658402afef891a3b73b/examples/offline) | A repeatable policy narrowing step and the exported grants and withheld list. | Host execution with synthetic policy inputs. |
| [Archived QNX build guide](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/README.md#use) · [Workload and check scripts](https://github.com/himanshu748/tether-qnx/tree/5312b72811a5682c724f868c0f8ee7e37e672067/qnx/demo) | How to rerun the workload and permission check from the archived source. | Requires a QNX SDP 8.0 and QEMU host. |

Open the [rendered report](https://tether-qnx.vercel.app/report.html) for a
quick walkthrough. For the archived version, download the raw HTML from the
commit-pinned report link and open it locally.

## Challenges

- The parser has to preserve the parts of the emitted policy that remain
  relevant to the narrowed application type.
- A recorded workload is not a complete specification. Before adopting the generated policy, review its grants and test additional legitimate operating modes.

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
- Peer review page: https://tether-qnx.vercel.app/review.html
- Recorded denial replay: https://tether-qnx.vercel.app/policy-replay.html
- Archived report: https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html
- Submitted Devpost project: https://devpost.com/software/tether-rnav8q
- Walkthrough with peer review (YouTube, 1:57, Devpost video): https://youtu.be/ncAVdDHP8Ds
- Live showcase: https://tether-qnx.vercel.app/
- Release v1.0.0: https://github.com/himanshu748/tether-qnx/releases/tag/v1.0.0
- Earlier YouTube walkthrough (1:40): https://youtu.be/bvBi7DJer9o

## Video chapters (`web/media/tether-walkthrough.mp4`, 1:57)

| Time | Show |
| --- | --- |
| 0:00 | The problem: a root QNX service holds every ability; what Tether does. |
| 0:15 | One command, four stages on a QNX 8.0 guest (observe, tighten, enforce, verify), then the live 2026-12-08 `tether run` and enforced boot console. |
| 0:35 | Report: the same five workload lines on both boots, the granted and withheld abilities, and `DENIED check /dev/tether-check`. |
| 1:00 | Replay of the recorded denial in the offline policy explorer (no QNX boot). |
| 1:15 | Peer review (`tether review`): unsupervised nearest-neighbour grant ranking across 25 QNX security types and the review page. |
