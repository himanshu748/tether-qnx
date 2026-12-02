# Tether

Generate and test least-privilege policy for a QNX workload.
[Replay the recorded QNX denial](https://tether-qnx.vercel.app/policy-replay.html).
[Judge proof and limits](PROOF.md).

Least-privilege QNX security policies, written from what your app actually does.

Tether runs an application on QNX OS 8.0 (in QEMU) under `secpolgenerate`, records
the abilities, channels and path attachments it really uses, and writes a security
policy for that one type and nothing else. It then reboots QNX with that policy enforced, reruns the app
with the same workload plus one fixed permission check, and shows in a report what QNX refused.

```
observe ──────────► tighten ──────► enforce ────────────► verify ──► report
boot --secpol=open   one type,      secpolcompile, reboot   workload   report.html
secpolgenerate       minus unused   --secpol=secure         + check    run.json
```

[Open the rendered QNX 8.0 report](https://tether-qnx.vercel.app/report.html) ·
[Inspect the archived report](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html?plain=1) ·
[Watch the submitted demo](https://youtu.be/bvBi7DJer9o).

The archived report records one QNX 8.0 x86-64 run in QEMU: three granted
abilities, 26 withheld entries from Tether's reference list, a zero workload
exit code on both boots, and one denial: the fixed check
that tries to set up a test resource manager at `/dev/tether-check`. The
enforced log contains the same five normal-workload lines as the observed log.
Use the browser's **Save page as** command on the self-contained report to
inspect it offline. See the
[QNX criterion-by-criterion evidence map](#qnx-judging-evidence) and
[judge evidence and replay scope](docs/DEVPOST.md#judge-evidence).
The [Devpost project](https://devpost.com/software/tether-rnav8q) was submitted
to the [QNX Global Hackathon](https://qnx.devpost.com/).

## QNX judging evidence

| [Official criterion](https://qnx.devpost.com/rules) | Evidence and scope |
|---|---|
| Technological Implementation | [Observed and enforced workload logs](https://tether-qnx.vercel.app/report.html#baseline) from one QNX 8.0 run in QEMU. |
| Design | [Generated policy](https://tether-qnx.vercel.app/report.html#policy) in the report that accompanies the workload and denial. The offline graph is not an effective-permissions audit. |
| Potential Impact | [Withheld abilities](https://tether-qnx.vercel.app/report.html#withheld) illustrate a narrower starting policy for an embedded service, not field adoption or real-time performance. |
| Innovation & AI Creativity | [Recorded denial](https://tether-qnx.vercel.app/report.html#denials) pairs an enforced rerun with a separate resource-manager check. No AI is claimed. |

For the browser walkthrough offline, open `web/index.html` from a checkout and choose **See evidence by judging criterion**.

## Try the policy diff offline

Clone the repository and run the following from its root with Python 3.10 or
newer. The [synthetic policy excerpts](https://github.com/himanshu748/tether-qnx/tree/dbb828c38aca361da627c658402afef891a3b73b/examples/offline)
let you run the same narrowing code used by the host tool without an SDK,
VM, or account.

```sh
python -m tether.cli tighten examples/offline/observed.secpol \
  --type sensor_t --unused examples/offline/unused.secpol \
  --json tether-offline.json
```

The output keeps `sensor_t`'s connection to `logger_t` and its `/dev/sensor`
attachment. It drops the unused `spawn` ability and omits the unrelated
`maintenance_t` rule. In the JSON, `policy_delta.removed` shows the exact
`spawn` entry with its `nonroot` flag; `retained` shows the channel and
device attachment, and `added` is empty. The receipt compares parsed entries
for the selected type, including individual ability ranges and class
permissions. It does not resolve effective permissions or run anything on QNX.
The [archived QNX report](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html?plain=1)
contains the separate target-run evidence.

### Explore the policy delta

For judges, this is a host-side review of saved inputs, separate from the
archived QNX run evidence. No boot or effective-permission check is part of
the explorer.

Generate a standalone HTML view from the same fixture (synthetic policy
text, not target-run evidence):

```sh
python -m tether.cli tighten examples/offline/observed.secpol \
  --type sensor_t --unused examples/offline/unused.secpol -o candidate.secpol
python -m tether.cli explore --observed examples/offline/observed.secpol \
  --policy candidate.secpol --type sensor_t -o explorer.html
```

Open `explorer.html` to expand retained, removed, and added entries and see
the outgoing type relationships in the candidate. For a captured run, use
`tether explore --run runs/telemetryd/run.json --observed runs/telemetryd/observed.secpol -o explorer.html`.
This compares the saved app policy, not the entire policy used to boot the
VM. To compare the entire saved system policy, use `--policy system.secpol
--type telemetry_t` instead. Without an observed policy the graph is shown
but no delta is claimed. The explorer neither starts QNX nor verifies
effective permissions.

## Use

Needs QNX SDP 8.0 (free non-commercial licence), `qemu-system-x86_64`, and an ssh key.

```sh
pip install -e .
source ~/qnx800/qnxsdp-env.sh
make -C qnx/demo                     # builds telemetryd with qcc

# observe, tighten, enforce and verify on a fresh QEMU image (~1 minute with KVM)
tether run qnx/demo/telemetryd --type telemetry_t \
  --workload qnx/demo/workload.sh --check qnx/demo/check.sh --out runs/telemetryd

# offline: tighten a policy captured from /dev/secpolgenerate/policy
tether tighten observed.secpol --type telemetry_t --unused unused.secpol \
  -o telemetry_t.secpol --json run.json          # --system for the whole bootable policy
```

`tether run` exits 0 only when the workload exits 0 on both boots, the check
script exits 0, and the app logs one permission denial for the check.
Both workload exit codes and the recorded verification state are in
`run.json`. New reports also compare the observed and enforced application-log
snapshots taken after the workload and before the permission check. A match is
exact recorded text, not proof of equivalent behaviour. A difference is shown
separately and does not change the exit verdict. The historical report linked
above is unchanged.

To rebuild a report from a saved run without the QNX SDK or a VM, run
`tether report runs/telemetryd/run.json -o replay.html`. This recomputes the
displayed verdict and log comparison from the recorded fields and labels the
output as a replay; it neither authenticates the input nor reruns the workload.

Your app needs a workload script that drives its normal behaviour
and a check script that asks for one fixed permission the workload never uses.
The check script must exit 0 and the app must log one `DENIED check ...` line
after the workload. The workload only covers what you exercise, so review the
generated policy before adopting it.

## Layout

| Path | What it is |
|---|---|
| `tether/secpol.py` | Parser/writer for the policy language `secpolgenerate` emits |
| `tether/tighten.py` | Extracts one type's rules, drops unused ones, ranks risk |
| `tether/target.py` | ssh/scp to the QNX target |
| `tether/qemu.py` | Builds and boots `mkqnximage` images, pins their sshd keys |
| `tether/pipeline.py` | The observe → tighten → enforce → verify loop |
| `tether/report.py` | Self-contained HTML report |
| `qnx/demo/` | `telemetryd`, a small QNX service, plus its workload and fixed permission check |

## Tests

```sh
python -m pytest
```

## License

Apache-2.0
