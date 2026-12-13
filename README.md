# Tether

Generate a least-privilege policy for a QNX service, then test it on an enforced QNX OS 8.0 boot. Tether uses QNX's native `secpolgenerate` and `secpolcompile` to turn the permissions a workload exercised into a reviewable candidate.

[Recorded QNX replay](https://tether-qnx.vercel.app/policy-replay.html) · [Demo (1:40)](https://youtu.be/bvBi7DJer9o) · [Walkthrough with peer review (1:57)](https://tether-qnx.vercel.app/media/tether-walkthrough.mp4) · [Judge proof and limits](PROOF.md) · [Devpost](https://devpost.com/software/tether-rnav8q)

## Verify in three steps

1. [Compare the two QNX workload logs](https://tether-qnx.vercel.app/report.html#workload-logs). Five lines match, and the separate resource-manager check is denied on the enforced boot.
2. [Generate a policy diff locally](#try-the-policy-diff-offline) with Python 3.10+. No SDK, VM, or account is needed; the inputs are synthetic.
3. [Run the full loop](#use) with QNX SDP 8.0 and QEMU to capture your own report.

Tether records abilities, channels, and path attachments for one QNX security type. It compiles a system policy with the selected type narrowed, reboots with enforcement enabled, and reruns the normal workload plus one fixed permission check.

```
observe ──────────► tighten ──────► enforce ────────────► verify ──► report
boot --secpol=open   one type,      secpolcompile, reboot   workload   report.html
secpolgenerate       minus unused   --secpol=secure         + check    run.json
```

[Open the rendered QNX 8.0 report](https://tether-qnx.vercel.app/report.html) ·
[Inspect the pinned report source](https://github.com/himanshu748/tether-qnx/blob/5312b72811a5682c724f868c0f8ee7e37e672067/web/report.html?plain=1).

The archived report records one QNX 8.0 x86-64 run in QEMU: three granted
abilities, 26 withheld entries from Tether's reference list, a zero workload
exit code on both boots, and one denial: the fixed check
that tries to set up a test resource manager at `/dev/tether-check`. The
enforced log contains the same five normal-workload lines as the observed log.
Use the browser's **Save page as** command on the self-contained report to
inspect it offline. See the
[QNX criterion-by-criterion evidence map](#qnx-judging-evidence) and
[judge evidence and replay scope](docs/DEVPOST.md#judge-evidence).

### What "withheld" means

"Withheld" is measured against a fixed checklist, not against observed behaviour. `ROOT_ABILITIES` in [`tether/cli.py`](tether/cli.py) names 28 QNX process-manager abilities that a root process would normally hold (for example `spawn`, `mem_phys`, `interrupt`, `reboot`). The report lists each of those the narrowed type does **not** hold. The 26 withheld entries in the archived report are those checklist abilities missing from `telemetry_t`'s generated policy; The other two checklist entries, `channel_connect` and `prot_exec`, appear among the three granted abilities. The withheld entries are not 26 separate permissions Tether saw the service use and then removed.

### Which code produced the QNX evidence

The archived report was produced by the code at commit [`5312b72`](https://github.com/himanshu748/tether-qnx/tree/5312b72811a5682c724f868c0f8ee7e37e672067) (2026-11-29). Later changes (PRs #13 to #23: separate workload/check evidence, log-snapshot comparison, malformed-rule reporting, offline explorer) were re-run against a QNX guest on 2026-12-08: `tether run` on `main` at commit `ecca0b4` (QNX SDP 8.0.0, QNX OS 8.0.0 in QEMU 10.0.13 under software emulation, since the build host had no working KVM) ended with verdict `denial-recorded`, both workload exit codes 0, the observed and enforced workload logs matching (five lines), 3 grants, 26 withheld reference entries, and the `/dev/tether-check` denial. The raw outputs are in [`evidence/2026-12-08/`](evidence/2026-12-08/) (`run.json`, `report.html`, policies, `tether-run-output.txt`, `enforced-boot-console.txt`). The historical report linked above is unchanged.

## QNX judging evidence

| [Official criterion](https://qnx.devpost.com/rules) | Evidence and scope |
|---|---|
| Technological Implementation | [Observed and enforced workload logs](https://tether-qnx.vercel.app/report.html#baseline) from one QNX 8.0 run in QEMU. |
| Design | [Generated policy](https://tether-qnx.vercel.app/report.html#policy) in the report that accompanies the workload and denial. The offline graph is not an effective-permissions audit. |
| Potential Impact | [Withheld abilities](https://tether-qnx.vercel.app/report.html#withheld) illustrate a narrower starting policy for an embedded service, not field adoption or real-time performance. |
| Innovation & AI Creativity | [Peer review](https://tether-qnx.vercel.app/review.html) learns, from the QNX-generated policy itself, which grants similar services rarely hold and ranks them for review with plain reasons ([how it works](#peer-review-which-grants-to-check-first)). The [recorded denial](https://tether-qnx.vercel.app/report.html#denials) pairs an enforced rerun with a separate resource-manager check. |

For the browser walkthrough offline, open `web/index.html` from a checkout and choose **See evidence by judging criterion**.

## Peer review: which grants to check first

`secpolgenerate` grants every ability a service exercised, so a generated policy is only as tight as the workload that produced it, and someone still has to read it. `tether review` ranks the grants a reviewer should look at first. It learns from the policy itself, with no labels, no cloud and no API key:

1. Each QNX security type becomes the set of abilities it holds.
2. Its peers are the k types most like it (Jaccard similarity, k = 5), so drivers are compared with drivers and daemons with daemons.
3. Score = ability risk (1 to 3) × the share of similarity-weighted peers that do **not** hold it. Every finding comes with a plain reason.

On the system policy that `secpolgenerate` wrote on the 2026-12-08 QNX OS 8.0.0 guest ([`evidence/2026-12-08/observed.secpol`](evidence/2026-12-08/observed.secpol)), it compared 25 types and put these first ([full list](evidence/2026-12-08/review.json), [review page](https://tether-qnx.vercel.app/review.html)):

| Score | Type | Grant | Why |
|---|---|---|---|
| 3.0 | `pci_server_t` | `mem_peer` | maps another process's memory; 0 of its 5 closest peers do |
| 3.0 | `qconn_t` | `xprocess_debug` | debugs other processes; 0 of 5 peers do |
| 3.0 | `sshd_t` | `gain_priv` | regains dropped privileges; 0 of 5 peers do |
| 2.4 | `io_usb_t` | `xprocess_mem_read` | reads another process's memory; 1 of 5 peers does |

The demo service `telemetry_t`, after Tether narrowed it, has no finding: its three grants are ones its peers hold too.

```sh
python3 -m tether.cli review evidence/2026-12-08/observed.secpol --html review.html
```

This is a ranking aid for a human reviewer, not a verdict: an unusual grant can be exactly what a service needs (a PCI server mapping physical memory, for example). It reads the parsed policy only and does not resolve effective permissions. It is a small unsupervised learning step, not a large model, and it runs offline on the host.

## Try the policy diff offline

From a checkout, run the following from its root with Python 3.10 or
newer. The [synthetic policy excerpts](https://github.com/himanshu748/tether-qnx/tree/dbb828c38aca361da627c658402afef891a3b73b/examples/offline)
let you run the same narrowing code used by the host tool without an SDK,
VM, or account.

```sh
python3 -m tether.cli tighten examples/offline/observed.secpol \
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
python3 -m tether.cli tighten examples/offline/observed.secpol \
  --type sensor_t --unused examples/offline/unused.secpol -o candidate.secpol
python3 -m tether.cli explore --observed examples/offline/observed.secpol \
  --policy candidate.secpol --type sensor_t -o explorer.html
```

Open `explorer.html` to expand retained, removed, and added entries and see
the outgoing type relationships in the candidate. For a captured run, use
`tether explore --run runs/telemetryd/run.json --observed runs/telemetryd/observed.secpol -o explorer.html`.
This compares the saved app policy, not the entire policy used to boot the
VM. To compare the entire saved system policy, use `--policy system.secpol
--type telemetry_t` instead. Without an observed policy the graph is shown
but no delta is claimed. The explorer neither starts QNX nor verifies
effective permissions. Use a new `-o` path if you regenerate the explorer; it does not overwrite an existing page.

## Use

For a native QNX run, install QNX SDP 8.0 (free non-commercial licence), `qemu-system-x86_64`, `make`, the OpenSSH client, and Python 3.10+ with `venv` support. Tether's default VM setup reads `~/.ssh/id_ed25519.pub`; create that key first if it does not exist, and make the matching private key available to SSH.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
source ~/qnx800/qnxsdp-env.sh
make -C qnx/demo                     # builds telemetryd with qcc

# observe, tighten, enforce and verify on a fresh QEMU image (~1 minute with KVM)
tether run qnx/demo/telemetryd --type telemetry_t \
  --workload qnx/demo/workload.sh --check qnx/demo/check.sh --out runs/telemetryd
```

`tether run` exits 0 only when the workload exits 0 on both boots, the check
script exits 0, and the app logs one permission denial for the check.
Both workload exit codes and the recorded verification state are in
`run.json`. New reports also compare the observed and enforced application-log
snapshots taken after the workload and before the permission check. A match is
exact recorded text, not proof of equivalent behaviour. A difference is shown
separately and does not change the exit verdict. The historical report linked
above is unchanged.

To narrow the saved observation offline and write separate review files:

```sh
tether tighten runs/telemetryd/observed.secpol --type telemetry_t \
  -o runs/telemetryd/offline-candidate.secpol --json runs/telemetryd/offline-delta.json
```

This command uses only the observed rules. If you separately captured
`/dev/secpolgenerate/unused` during observation, pass it with `--unused`; the
native run uses that input but does not save it. The run saves its narrowed
app policy as `telemetry_t.secpol` and the policy it compiles as
`system.secpol`.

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

Use a Python 3.10+ virtual environment; only the test runner needs installing for the host suite.

```sh
python -m pip install pytest
python -m pytest
```

## Adding another target service

The demo target `telemetryd` is intentionally small. To evaluate Tether on a service of your own, provide three things and pass them to `tether run`:

1. The service binary built with `qcc` for x86-64.
2. `--workload`: a script that drives the service's normal behaviour and exits 0 when it succeeds.
3. `--check`: a script that triggers exactly one permission the workload never uses, and a service-side log line `DENIED check ...` when QNX refuses it.

Review the generated policy before adopting it: a workload only covers what it exercises.

## AI assistance

AI coding tools assisted development: Devin (Cognition) sessions wrote many of the pull requests (`devin/*` branches and Devin co-author lines in the history), and OpenAI Codex assisted with report clarity and workload verification. All changes were reviewed and merged by the author. At runtime, `tether review` uses unsupervised nearest-neighbour comparison of the policy's types; no language model or network service is involved.

## License

Apache-2.0
