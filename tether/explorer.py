"""Render an offline comparison of parsed policy statements."""
from __future__ import annotations

from collections import defaultdict
from html import escape

from .report import Run
from .secpol import AbilityRule, AttachRule, ClassRule, Policy
from .tighten import policy_delta


def type_edges(policy: Policy, subject: str, observed: Policy | None = None) -> dict[str, list[str]]:
    edges: dict[str, set[str]] = defaultdict(set)
    known_types = set(policy.types)
    if observed is not None:
        known_types.update(observed.types)

    def add(target: str, label: str) -> None:
        if target == "self":
            target = subject
        edges[target].add(label)

    for rule in policy.rules_for(subject):
        if isinstance(rule, ClassRule):
            add(rule.target, f"{rule.klass}: {', '.join(rule.perms)}")
        elif isinstance(rule, AbilityRule):
            if rule.target != "self":
                add(rule.target, "ability rule target")
            for name in ("channel_connect", "settypeid"):
                for target in rule.abilities.get(name, []):
                    if target in known_types:
                        add(target, name)
        elif isinstance(rule, AttachRule) and rule.ftype:
            add(rule.ftype, f"attach: {rule.path}")
    for statement in policy.other:
        words = statement.rstrip(";").split()
        if len(words) == 3 and words[:2] == ["default_spawn_type", subject]:
            add(words[2], "default spawn type")
    return {target: sorted(labels) for target, labels in sorted(edges.items())}


def recorded_check(run: Run) -> str:
    snapshot = run.enforced_workload_log
    check_log = run.sandboxed_log
    if snapshot is not None:
        check_log = check_log[len(snapshot):] if check_log.startswith(snapshot) else ""
    check_lines = set(check_log.splitlines())
    logged_denials = [line for line in run.denials if line in check_lines]
    confirmed = run.verification == "denial-recorded" and bool(logged_denials)
    verdict = "Recorded denial found" if confirmed else "Recorded denial not confirmed"
    exits = ", ".join(
        str(code) if code is not None else "unavailable"
        for code in (run.observed_workload_exit, run.enforced_workload_exit)
    )
    lines = "\n".join(logged_denials) or "No matching application-log lines."
    return (
        '<section aria-labelledby="recorded-title"><h2 id="recorded-title">Recorded enforcement check</h2>'
        f'<p><strong>{escape(verdict)}</strong> · {escape(run.app)} · {escape(run.image)}</p>'
        '<p>Replay only. No new QNX boot or permission check ran.</p>'
        f'<p>Observed / enforced workload exit codes: {exits}.</p>'
        f'<blockquote><code>{escape(lines)}</code></blockquote>'
        '<p class="muted">The verdict comes from the archived run and its log, not from the graph. '
        'The graph shows only the selected app policy, not the full effective system policy.</p></section>'
    )


def render_explorer(
    candidate: Policy, subject: str, source: str, observed: Policy | None = None, *,
    run: Run | None = None,
) -> str:
    edges = type_edges(candidate, subject, observed)
    graph = "".join(
        f'<li><span aria-hidden="true">→</span><div><strong>{escape(target)}</strong>'
        f'<br>{escape("; ".join(labels))}</div></li>'
        for target, labels in edges.items()
    )
    graph = (
        f'<div class="graph"><p class="source">{escape(subject)}</p><ul>{graph}</ul></div>'
        if edges else "<p>No parsed outgoing type references for this selection.</p>"
    )
    delta = "<p>No observed policy supplied. Retained, removed, and added entries cannot be determined.</p>"
    if observed is not None:
        buckets = policy_delta(observed, candidate, subject)
        delta = '<div class="delta">' + "".join(
            f'<details class="{kind}"{" open" if kind == "removed" else ""}>'
            f'<summary>{kind.title()} <span>{len(entries)}</span></summary>'
            + ("<ul>" + "".join(f"<li><code>{escape(entry)}</code></li>" for entry in entries) + "</ul>"
               if entries else "<p>No entries.</p>")
            + "</details>"
            for kind, entries in buckets.items()
        ) + "</div>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tether Policy Explorer · {escape(subject)}</title>
<style>
:root {{ color-scheme:dark; font:16px/1.5 system-ui,sans-serif; color:#e5edf8; background:#0a101b }}
* {{ box-sizing:border-box }} body {{ margin:0 }}
main {{ width:min(72rem,100%); margin:auto; padding:clamp(1rem,4vw,3rem) }}
header {{ border-bottom:1px solid #3d536d; padding-bottom:1rem }}
h1 {{ font-size:clamp(2rem,6vw,4rem); margin:.2rem 0 }} h2 {{ margin:1.4rem 0 .55rem }}
p {{ margin:.45rem 0 }} .eyebrow {{ letter-spacing:.12em; text-transform:uppercase; color:#9ac5ff }}
.muted {{ color:#b5c4d7 }} .graph {{ display:flex; flex-wrap:wrap; align-items:flex-start; gap:1rem }}
.source,details,.graph li {{ background:#142136; border:1px solid #405a7b; border-radius:.6rem }}
.source {{ padding:.8rem; margin:0; font-weight:bold; color:#a9d1ff; overflow-wrap:anywhere }}
.graph ul {{ display:grid; gap:.45rem; padding:0; margin:0; list-style:none }}
.graph li {{ display:flex; gap:.7rem; padding:.6rem; overflow-wrap:anywhere }}
.graph span {{ color:#9ac5ff }} .delta {{ display:grid; gap:.65rem;
  grid-template-columns:repeat(auto-fit,minmax(min(15rem,100%),1fr)); align-items:start }}
details {{ padding:.7rem }} summary {{ font-weight:700; cursor:pointer }} summary span {{ margin-left:.3rem }}
summary:focus-visible {{ outline:2px solid #9ac5ff; outline-offset:3px }}
.removed summary {{ color:#ffb19f }} .added summary {{ color:#94e5bd }}
.delta ul {{ padding-left:1.25rem }} li+li {{ margin-top:.45rem }}
code {{ white-space:pre-wrap; overflow-wrap:anywhere }}
</style></head>
<body><main>
<header><p class="eyebrow">Tether · offline policy inspection</p>
<h1>Policy Explorer</h1><p><strong>{escape(subject)}</strong> · {escape(source)}</p>
<p class="muted">Parsed statements only. This does not establish effective permissions or run QNX.</p></header>
{recorded_check(run) if run is not None else ""}
<section aria-labelledby="graph-title"><h2 id="graph-title">Allowed-type graph</h2>
<p class="muted">Outgoing class, typed ability, attach and spawn-default references in the candidate.</p>
{graph}</section>
<section aria-labelledby="delta-title"><h2 id="delta-title">Policy delta</h2>{delta}</section>
</main></body></html>"""
