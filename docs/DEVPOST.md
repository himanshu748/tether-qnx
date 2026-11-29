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
2. **Tighten:** narrows the rules for the chosen process type, dropping unused grants and preserving the other types' rules for a bootable policy.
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
[Inspect the immutable report snapshot](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html).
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

## Copy-ready correction for the public Devpost entry

Replace the public entry's outdated statement that the archived logs do not
contain workload exit statuses with this wording:

> Tether derives a reviewable, per-process QNX 8.0 policy from an exercised
> workload. The [archived report](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html)
> records one QNX SDP 8.0 x86-64 QEMU run of the telemetryd demo. It reports
> exit code 0 for both the observed and enforced normal-workload runs, and the
> same five normal-workload output lines in both logs. After the enforced
> workload, a separate fixed check attempts to register a test resource
> manager at /dev/tether-check; the report records the denial
> “DENIED check /dev/tether-check: Operation not permitted.” This check is not
> part of normal operation. These are archived results for this scripted
> workload and this one fixed check—not a fresh rerun, evidence for untested
> operating modes, or a general security guarantee. The repository also
> includes a separate host-only synthetic policy example.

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
- Devpost project: https://devpost.com/software/tether-rnav8q (draft)
- Video: no public, playable video verified

## Editor note: archive provenance and video availability

The immutable report linked above is the web/report.html blob at commit
5312b72811a5682c724f868c0f8ee7e37e672067; its SHA-256 is
f63def2398c8356ffc24176f4d5f436e677327c7f878d996ce0080f3dfe17b0f, the
same hash as the report in current main. History shows the earlier report at
ddee033 had missing workload exit statuses and an older check result. Commit 5312b72
replaced it with the fixed /dev/tether-check check and the recorded observed
and enforced exit codes of 0. The merged [PR #9](https://github.com/himanshu748/tether-qnx/pull/9)
describes a fresh QNX 8.0/QEMU run and its QNX qcc build. The report embeds
the resulting policy, logs, verdict, and exit codes, but no separate run.json
or raw secpolgenerate captures are tracked; this correction does not
independently reproduce that archived run.

No accessible video file was found in the repository or local Tether-related
artifacts, and the [public Devpost page](https://devpost.com/software/tether-rnav8q)
says a new native video is unavailable. PR #9 notes that a captioned recording
remained for private approval, but no playable asset or link was available to
verify that it shows the normal workload. A private recording may exist; its
contents are unverified. Do not use the former time-coded chapter list as
evidence or claim that a video is attached. No footage was created for this
correction. Add a video link only after a genuine recording is available and
checked against the submission rules.
