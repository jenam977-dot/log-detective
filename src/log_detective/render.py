"""Renderers: table, Markdown, JSON, self-contained HTML. All values escaped."""
from __future__ import annotations

import html
import json


def _ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-"


def _cluster_dict(c):
    return {"id": c.id, "level": c.level, "template": c.template, "count": c.count,
            "first": _ts(c.first), "last": _ts(c.last), "example": c.example,
            "burst_per_minute": c.burst_per_minute(), "trend": c.trend(),
            "stack_traces": c.stack_count,
            "sources": dict(c.sources), "loggers": dict(c.loggers)}


def to_dict(r):
    rc = r["root_cause"]
    return {
        "total": r["total"], "errors": r["errors"], "warnings": r["warnings"],
        "fatals": r["fatals"], "error_rate": r["error_rate"],
        "health": r["health"], "grade": r["grade"], "redactions": r["redactions"],
        "levels": r["levels"], "start": _ts(r["start"]), "end": _ts(r["end"]),
        "error_clusters": r["error_clusters"],
        "findings": r["findings"],
        "clusters": [_cluster_dict(c) for c in r["clusters"]],
        "timeline": [{"start": _ts(b["start"]), "total": b["total"],
                      "errors": b["errors"], "warnings": b["warnings"],
                      "anomaly": bool(b.get("anomaly"))} for b in r["timeline"]],
        "bucket_seconds": r["bucket_seconds"],
        "root_cause": None if not rc else {
            "incident_start": _ts(rc["incident_start"]),
            "candidates": [{"score": c["score"], "reasons": c["reasons"],
                            "cluster": _cluster_dict(c["cluster"])}
                           for c in rc["candidates"]]},
        "causal_timeline": [{"time": _ts(e.ts), "level": e.level,
                             "message": e.message, "marker": e.marker}
                            for e in r["causal_timeline"]],
    }


def render_json(r):
    return json.dumps(to_dict(r), indent=2)


def _summary_lines(r):
    return [
        f"Health {r['health']}/100 ({r['grade']})  events={r['total']} "
        f"errors={r['errors']} warnings={r['warnings']} fatals={r['fatals']} "
        f"error_rate={r['error_rate']:.1%}",
        f"Window {_ts(r['start'])} .. {_ts(r['end'])}  "
        f"error types={r['error_clusters']}  secrets redacted={r['redactions']}",
    ]


def render_table(r):
    out = ["Log Detective", *_summary_lines(r), ""]
    if r["findings"]:
        out.append("Findings:")
        for f in r["findings"]:
            out.append(f"  [{f['severity'].upper()}] {f['code']} {f['message']}")
            out.append(f"      fix: {f['fix']}")
        out.append("")
    rc = r["root_cause"]
    if rc and rc["candidates"]:
        out.append(f"Root-cause candidates (incident start {_ts(rc['incident_start'])}):")
        for c in rc["candidates"]:
            cl = c["cluster"]
            out.append(f"  {c['score']:5.1f}  [{cl.level}] x{cl.count} {cl.template[:100]}")
            for reason in c["reasons"]:
                out.append(f"         - {reason}")
        out.append("")
    out.append("Top clusters:")
    for c in r["clusters"]:
        out.append(f"  [{c.level:<5}] x{c.count:<6} burst {c.burst_per_minute()}/min "
                   f"{c.trend():<7} {c.template[:100]}")
    if r["causal_timeline"]:
        out += ["", "Causal timeline (markers + first sightings):"]
        for e in r["causal_timeline"]:
            tag = "MARKER" if e.marker else e.level
            out.append(f"  {_ts(e.ts)} [{tag:<6}] {e.message[:110]}")
    return "\n".join(out) + "\n"


def render_markdown(r):
    out = ["# Log Detective report", ""]
    out += [f"- {line}" for line in _summary_lines(r)]
    if r["findings"]:
        out += ["", "## Findings", ""]
        for f in r["findings"]:
            out.append(f"- **{f['severity']} {f['code']}** {f['message']}  \n  Fix: {f['fix']}")
    rc = r["root_cause"]
    if rc and rc["candidates"]:
        out += ["", f"## Root-cause candidates (incident start {_ts(rc['incident_start'])})", ""]
        for c in rc["candidates"]:
            cl = c["cluster"]
            out.append(f"### {c['score']}/100 [{cl.level}] x{cl.count} `{cl.template}`")
            out += [f"- {reason}" for reason in c["reasons"]]
            out.append("")
    out += ["## Top clusters", "",
            "| Level | Count | Burst/min | Trend | Template |",
            "|---|---|---|---|---|"]
    for c in r["clusters"]:
        tpl = c.template.replace("|", "\\|")
        out.append(f"| {c.level} | {c.count} | {c.burst_per_minute()} | {c.trend()} | `{tpl}` |")
    if r["causal_timeline"]:
        out += ["", "## Causal timeline", ""]
        for e in r["causal_timeline"]:
            tag = "MARKER" if e.marker else e.level
            out.append(f"- `{_ts(e.ts)}` **{tag}** {e.message}")
    return "\n".join(out) + "\n"


def render_html(r):
    esc = html.escape
    tl = r["timeline"]
    max_total = max((b["total"] for b in tl), default=1) or 1
    bars = []
    w = max(8, 720 // max(len(tl), 1))
    for i, b in enumerate(tl):
        h = int(120 * b["total"] / max_total)
        eh = int(120 * b["errors"] / max_total)
        color = "#d64545" if b.get("anomaly") else "#4a7fb5"
        bars.append(
            f'<rect x="{i*w}" y="{130-h}" width="{max(w-1,1)}" height="{h}" fill="{color}" opacity="0.35">'
            f'<title>{esc(_ts(b["start"]))} total={b["total"]} errors={b["errors"]}</title></rect>'
            f'<rect x="{i*w}" y="{130-eh}" width="{max(w-1,1)}" height="{eh}" fill="#d64545">'
            f'<title>{esc(_ts(b["start"]))} errors={b["errors"]}</title></rect>')
    svg = (f'<svg width="{max(len(tl)*w,60)}" height="140" role="img" '
           f'aria-label="event timeline">{"".join(bars)}</svg>') if tl else "<p>No timestamps found.</p>"
    findings = "".join(
        f'<li><b>{esc(f["severity"])} {esc(f["code"])}</b> {esc(f["message"])}<br>'
        f'<span class="fix">Fix: {esc(f["fix"])}</span></li>' for f in r["findings"])
    rc = r["root_cause"]
    candidates = ""
    if rc:
        for c in rc["candidates"]:
            cl = c["cluster"]
            reasons = "".join(f"<li>{esc(x)}</li>" for x in c["reasons"])
            candidates += (f'<div class="card"><h3>{c["score"]}/100 [{esc(cl.level)}] '
                           f'x{cl.count}</h3><code>{esc(cl.template)}</code>'
                           f'<p>Example: {esc(cl.example)}</p><ul>{reasons}</ul></div>')
    rows = "".join(
        f"<tr><td>{esc(c.level)}</td><td>{c.count}</td><td>{c.burst_per_minute()}</td>"
        f"<td>{esc(c.trend())}</td><td><code>{esc(c.template)}</code></td></tr>"
        for c in r["clusters"])
    causal = "".join(
        f"<li><code>{esc(_ts(e.ts))}</code> <b>{'MARKER' if e.marker else esc(e.level)}</b> "
        f"{esc(e.message)}</li>" for e in r["causal_timeline"])
    summary = "<br>".join(esc(x) for x in _summary_lines(r))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Log Detective report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;max-width:960px}}
.card{{border:1px solid #ccc;border-radius:8px;padding:1rem;margin:.5rem 0}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ddd;padding:.3rem .5rem;text-align:left}}
code{{word-break:break-all}}.fix{{color:#555}}</style></head><body>
<h1>Log Detective report</h1><p>{summary}</p>
<h2>Timeline (red = errors, bright red = spike)</h2>{svg}
<h2>Findings</h2><ul>{findings or '<li>None</li>'}</ul>
<h2>Root-cause candidates</h2>{candidates or '<p>No errors found.</p>'}
<h2>Top clusters</h2><table><tr><th>Level</th><th>Count</th><th>Burst/min</th>
<th>Trend</th><th>Template</th></tr>{rows}</table>
<h2>Causal timeline</h2><ul>{causal}</ul>
</body></html>
"""


def render_compare_table(d):
    out = ["Log Detective compare", "", f"New error/warning types: {len(d['new'])}"]
    for c in d["new"]:
        out.append(f"  NEW [{c.level}] x{c.count} {c.template[:110]}")
    out.append(f"\nResolved types: {len(d['resolved'])}")
    for c in d["resolved"]:
        out.append(f"  GONE [{c.level}] x{c.count} {c.template[:110]}")
    out.append(f"\nChanged volume: {len(d['changed'])}")
    for x in d["changed"]:
        c = x["cluster"]
        out.append(f"  [{c.level}] {x['before']} -> {x['after']} ({x['delta_pct']:+.1f}%) {c.template[:90]}")
    return "\n".join(out) + "\n"


def render_compare_json(d):
    return json.dumps({
        "new": [_cluster_dict(c) for c in d["new"]],
        "resolved": [_cluster_dict(c) for c in d["resolved"]],
        "changed": [{"cluster": _cluster_dict(x["cluster"]), "before": x["before"],
                     "after": x["after"], "delta_pct": x["delta_pct"]}
                    for x in d["changed"]]}, indent=2)
