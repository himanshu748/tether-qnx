"""Peer review for generated QNX policies.

secpolgenerate grants every ability a service exercised, so the policy is only as tight as the
workload was. A reviewer still has to decide which grants deserve a second look. `review` learns
what normal looks like from the policy itself, with no labels and no network:

1. Each security type becomes a vector of the abilities it holds.
2. For every type, its k most similar types (Jaccard similarity of those sets) are its peers.
3. An ability that few similar peers hold, weighted by how much that ability can do, is ranked
   for review first, with a plain reason ("1 of its 5 closest peers holds it").

It is a ranking aid, not a verdict: an unusual grant may be exactly what the service needs.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .secpol import Policy

# How much damage misuse of an ability could do, 1 (routine) to 3 (crosses process or hardware
# boundaries). Anything not listed counts as 1.
RISK = {
    "mem_phys": 3, "mem_peer": 3, "xprocess_mem_read": 3, "xprocess_debug": 3, "trace": 3,
    "prot_write_and_exec": 3, "able_priv": 3, "gain_priv": 3, "reboot": 3, "spawn_setuid": 3,
    "spawn_setgid": 3, "interrupt": 2, "io": 2, "setuid": 2, "setgid": 2, "settypeid": 2,
    "able_create": 2, "chroot": 2, "path_trust": 2, "network/rawsocket": 2, "network/admin": 2,
    "xprocess_query": 2, "clockset": 2, "signal": 2,
}

MEANING = {
    "mem_phys": "map physical memory",
    "mem_peer": "map another process's memory",
    "xprocess_mem_read": "read another process's memory",
    "xprocess_debug": "debug other processes",
    "xprocess_query": "query other processes",
    "trace": "use the kernel tracer",
    "prot_write_and_exec": "map memory both writable and executable",
    "able_priv": "grant itself new abilities",
    "gain_priv": "regain dropped privileges",
    "reboot": "reboot the system",
    "interrupt": "attach to hardware interrupts",
    "io": "access I/O ports",
    "setuid": "change its user ID",
    "setgid": "change its group ID",
    "settypeid": "change its security type",
    "spawn_setuid": "spawn children as another user",
    "spawn_setgid": "spawn children as another group",
    "able_create": "create custom abilities",
    "chroot": "change its root directory",
    "path_trust": "mark paths as trusted",
    "network/rawsocket": "open raw network sockets",
    "network/admin": "administer network interfaces",
    "clockset": "set the system clock",
    "signal": "signal other users' processes",
}


@dataclass
class Finding:
    type: str
    ability: str
    risk: int
    peers: list[str]
    peers_holding: list[str]
    score: float
    reason: str


def ability_sets(policy: Policy) -> dict[str, set[str]]:
    """Ability names per security type, skipping types that hold none."""
    subjects = dict.fromkeys(r.subject for r in policy.rules)
    sets = {s: set(policy.abilities_of(s)) for s in subjects}
    return {s: a for s, a in sets.items() if a}


def jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if a or b else 0.0


def neighbours(sets: dict[str, set[str]], subject: str, k: int) -> list[tuple[str, float]]:
    mine = sets[subject]
    scored = [(other, jaccard(mine, theirs)) for other, theirs in sets.items() if other != subject]
    scored.sort(key=lambda x: (-x[1], x[0]))
    return [(o, s) for o, s in scored[:k] if s > 0]


def review(policy: Policy, k: int = 5, only: str | None = None, min_score: float = 1.0) -> list[Finding]:
    """Rank grants that the closest peers rarely hold. Deterministic for a given policy."""
    if k < 1:
        raise ValueError("k must be at least 1")
    sets = ability_sets(policy)
    findings: list[Finding] = []
    for subject in sorted(sets):
        if only and subject != only:
            continue
        peers = neighbours(sets, subject, k)
        if not peers:
            continue
        total = sum(s for _, s in peers)
        for ability in sorted(sets[subject]):
            holding = [o for o, _ in peers if ability in sets[o]]
            support = sum(s for o, s in peers if ability in sets[o]) / total
            risk = RISK.get(ability, 1)
            score = round(risk * (1 - support), 3)
            if score < min_score:
                continue
            what = f"can {MEANING[ability]} ({ability})" if ability in MEANING else f"holds {ability}"
            reason = (
                f"{subject} {what}; "
                f"{len(holding)} of its {len(peers)} closest peers hold it"
                + (f" ({', '.join(holding)})" if holding else "")
            )
            findings.append(Finding(subject, ability, risk, [o for o, _ in peers], holding, score, reason))
    findings.sort(key=lambda f: (-f.score, -f.risk, f.type, f.ability))
    return findings


def summary(policy: Policy, k: int = 5, only: str | None = None) -> dict:
    sets = ability_sets(policy)
    found = review(policy, k=k, only=only)
    return {
        "method": (
            "Unsupervised peer comparison: each type's k most similar types by Jaccard similarity "
            "of ability sets; score = ability risk (1-3) x share of similarity-weighted peers that "
            "do not hold it. A ranking aid for reviewers, not a verdict."
        ),
        "k": k,
        "types_compared": len(sets),
        "findings": [asdict(f) for f in found],
    }


def render_html(data: dict, source: str) -> str:
    """Self-contained review page in the same style as web/index.html."""
    import html
    import json

    payload = json.dumps({**data, "source": source}).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    top = data["findings"][:3]
    top_html = "".join(
        f'<li><b>{html.escape(f["type"])}</b> · {html.escape(f["ability"])}</li>' for f in top
    ) or "<li>No grant stands out from its peers.</li>"
    return _PAGE.replace("{{SOURCE}}", html.escape(source)).replace(
        "{{TYPES}}", str(data["types_compared"])).replace(
        "{{COUNT}}", str(len(data["findings"]))).replace(
        "{{K}}", str(data["k"])).replace("{{TOP}}", top_html).replace("{{DATA}}", payload)


_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tether peer review: which QNX grants to check first</title>
<style>
:root{--bg:#07090d;--panel:#0f141c;--line:#1d2633;--ink:#e8eef6;--mute:#8492a6;--ok:#3ddc97;--bad:#ff5d73;--warn:#ffb547;--acc:#6aa8ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
a{color:var(--acc)}
main{max-width:1040px;margin:0 auto;padding:40px 24px 80px}
.eyebrow{color:var(--acc);font-weight:600;font-size:13px;letter-spacing:.14em;text-transform:uppercase}
h1{font-size:clamp(30px,4.6vw,52px);line-height:1.05;letter-spacing:-.03em;margin:.2em 0 .3em}
.lede{color:var(--mute);max-width:720px;font-size:18px;margin:0}
.stats{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));margin:28px 0}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px}
.stat b{display:block;font-size:30px;letter-spacing:-.02em}.stat span{color:var(--mute);font-size:14px}
.how{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(min(280px,100%),1fr));margin:0 0 28px}
.how div{background:linear-gradient(180deg,#111824,#0c1119);border:1px solid var(--line);border-radius:16px;padding:18px;color:var(--mute);font-size:15px}
.how strong{color:var(--ink);display:block;margin-bottom:4px}
.top{background:var(--panel);border:1px solid #2c3c52;border-radius:16px;padding:18px 22px;margin:0 0 28px}
.top ol{margin:8px 0 0;padding-left:22px}.top li{margin:4px 0}
.controls{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:0 0 16px}
select,input{background:#05070a;color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:9px 12px;font:inherit}
label{color:var(--mute);font-size:14px;display:flex;gap:8px;align-items:center}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:16px 18px;margin:0 0 12px;display:grid;grid-template-columns:72px 1fr;gap:16px;align-items:start}
.score{font:700 22px ui-monospace,monospace;text-align:center;border-radius:12px;padding:10px 0}
.r3{background:#ff5d7322;color:var(--bad)}.r2{background:#ffb54722;color:var(--warn)}.r1{background:#6aa8ff22;color:var(--acc)}
.card h3{margin:0 0 4px;font-size:17px}.card h3 code{color:#cfe1ff;font-size:15px}
.card p{margin:0 0 8px;color:var(--mute)}
.bar{height:6px;background:#1d2633;border-radius:99px;overflow:hidden;margin:6px 0 10px}.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--ok),var(--acc))}
.chips{display:flex;gap:6px;flex-wrap:wrap}.chip{font:12px ui-monospace,monospace;border:1px solid var(--line);border-radius:99px;padding:2px 9px;color:var(--mute)}
.chip.has{border-color:#3ddc9766;color:var(--ok)}
.empty{color:var(--mute);padding:20px;text-align:center;border:1px dashed var(--line);border-radius:16px}
.limits{margin-top:32px;color:var(--mute);font-size:14px;border-top:1px solid var(--line);padding-top:18px}
@media (max-width:560px){.card{grid-template-columns:1fr}}
</style>
</head>
<body>
<main>
  <div class="eyebrow">Tether · peer review</div>
  <h1>Which QNX grants should a reviewer check first?</h1>
  <p class="lede">Tether compares every service in the policy with the services most like it. A grant that few similar services hold, and that can do real damage, goes to the top of the list with the reason in plain words.</p>
  <div class="stats">
    <div class="stat"><b>{{TYPES}}</b><span>QNX security types compared</span></div>
    <div class="stat"><b>{{COUNT}}</b><span>grants ranked for a second look</span></div>
    <div class="stat"><b>{{K}}</b><span>closest peers per type</span></div>
  </div>
  <div class="how">
    <div><strong>1. Learn from the policy itself</strong>Each type is the set of abilities QNX's <code>secpolgenerate</code> saw it use. No labels, no cloud, no API key.</div>
    <div><strong>2. Find each type's peers</strong>Its closest types by Jaccard similarity of those sets, so drivers are compared with drivers and daemons with daemons.</div>
    <div><strong>3. Rank the odd grants</strong>Score = ability risk (1 to 3) × the share of peers that do not hold it. 3.0 means a high-risk grant no peer holds.</div>
  </div>
  <div class="top"><strong>Check these first</strong><ol>{{TOP}}</ol></div>
  <div class="controls">
    <label>Type <select id="type"><option value="">All types</option></select></label>
    <label>Risk <select id="risk"><option value="0">Any</option><option value="2">2 and up</option><option value="3">3 only</option></select></label>
    <label><input id="q" placeholder="Search ability or type"></label>
  </div>
  <div id="findings"><div id="list"></div></div>
  <p class="limits">Source: {{SOURCE}}. This is a ranking aid for a human reviewer, not a verdict: an unusual grant can be exactly what a service needs (a PCI server mapping physical memory, for example). It reads the parsed policy only; it does not resolve effective permissions or run anything on QNX.</p>
</main>
<script type="application/json" id="data">{{DATA}}</script>
<script>
const D=JSON.parse(document.getElementById('data').textContent);
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
[...new Set(D.findings.map(f=>f.type))].sort().forEach(t=>{const o=document.createElement('option');o.value=o.textContent=t;$('type').appendChild(o)});
function draw(){
  const t=$('type').value,r=+$('risk').value,q=$('q').value.trim().toLowerCase();
  const rows=D.findings.filter(f=>(!t||f.type===t)&&f.risk>=r&&(!q||(f.type+' '+f.ability).toLowerCase().includes(q)));
  $('list').innerHTML=rows.length?rows.map(f=>`<article class="card"><div class="score r${f.risk}" title="risk ${f.risk} of 3">${f.score.toFixed(1)}</div><div><h3>${esc(f.type)} · <code>${esc(f.ability)}</code></h3><p>${esc(f.reason)}</p><div class="bar" title="share of peers holding it"><i style="width:${Math.round(100*f.peers_holding.length/Math.max(1,f.peers.length))}%"></i></div><div class="chips">${f.peers.map(p=>`<span class="chip ${f.peers_holding.includes(p)?'has':''}">${esc(p)}</span>`).join('')}</div></div></article>`).join(''):'<div class="empty">No grants match these filters.</div>';
}
['type','risk','q'].forEach(id=>$(id).addEventListener('input',draw));draw();
</script>
</body>
</html>
"""
