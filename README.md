# Log Detective

**Your log has 50,000 lines. The root cause is one of them. Log Detective finds it.**

It parses plain, JSON-lines, and logfmt logs, mines message templates,
clusters near-duplicate errors, detects the incident spike against the log's
own baseline, and scores root-cause candidates with written evidence —
first-seen timing, cascade order, preceding deploys/config changes/warnings.
Secrets found in logs are redacted before anything is printed. Zero
dependencies, no LLM, no network: your logs never leave the machine.

## Install

```bash
pip install rootcause-log-detective
# or: pipx install rootcause-log-detective
```

## Quick start

```bash
log-detective app.log
log-detective app.log worker.log.gz --format html --output report.html
kubectl logs deploy/api | log-detective -
log-detective compare before.log after.log   # new / resolved / changed error types
```

Demo (synthetic incident included):

```bash
log-detective examples/app.log --fail-on never
```

```
Health 34.0/100 (F)  events=79 errors=59 warnings=1 ...
Root-cause candidates (incident start 2026-12-27 03:00:00):
   77.5  [ERROR] x31 database connection pool exhausted waiting=<num> timeout=<num>
         - first seen 0 min after incident start
         - 3 other error type(s) began within 30 min after it
         - preceded by: config loaded: database pool size reduced to 5
```

The checkout and payment errors score lower: they started minutes later.
That is the cascade, not the cause.

## How it works

1. **Parse** — plain text (ISO/epoch/slash timestamps), JSON lines
   (pino/winston/structlog field names, numeric levels), logfmt. Multi-line
   stack traces (Python/Java/Go) fold into their parent event.
2. **Redact** — bearer tokens, `api_key=`/`password=`/`secret=` values, AWS
   keys, GitHub tokens, `sk-` keys, JWTs, URL credentials, and emails are
   removed before storage, and counted as a finding (LD001). There is no
   `--no-redact` flag, on purpose.
3. **Template** — UUIDs, IPs, hex IDs, URLs, paths, quoted strings, numbers,
   and durations become placeholders, so `order 123 failed` and
   `order 987 failed` are one error type.
4. **Cluster** — exact templates merge, then near-duplicates merge by
   token Dice similarity (≥ 0.85), so wording drift doesn't split one bug
   into five rows. Each cluster gets count, burst/min, trend, stack-trace
   count, sources, and loggers.
5. **Detect the incident** — timeline buckets (auto-sized) with robust
   median/MAD spike detection on error counts.
6. **Score root cause** — candidates earn points for appearing at incident
   start, preceding other new error types (cascade), following a
   deploy/restart/config marker, following warnings, fatal severity, and
   stack traces. Every point comes with a written reason. Later errors are
   explicitly labelled "likely cascade".
7. **Report** — health score 0–100 + grade, findings with fixes, causal
   timeline (markers + first sightings), table / JSON / Markdown /
   self-contained HTML with an SVG timeline.

## CI gate

```bash
log-detective app.log --min-health 70        # exit 1 below 70
log-detective app.log --fail-on warning      # exit 1 on any warning+
log-detective compare base.log new.log       # exit 1 if new error types appear
```

Exit codes: `0` clean, `1` gate tripped, `2` usage/IO error.

## Options

| Flag | Meaning |
|---|---|
| `--format table\|json\|markdown\|html` | output format |
| `--output FILE` | write report to file |
| `--top N` | clusters to show (default 20) |
| `--window MIN` | root-cause cascade window (default 30) |
| `--bucket SEC` | timeline bucket size (auto if unset) |
| `--level LEVEL` | minimum level to include |
| `--since / --until ISO` | time filter |
| `--fail-on error\|warning\|never` | exit-1 severity (default error) |
| `--min-health N` | exit 1 below this health score |

## Honest limits

- Root-cause scoring is evidence ranking, not proof. It tells you where to
  look first and why; you still read the first stack trace.
- Logs without timestamps still cluster and score on severity/volume, but
  incident timing and cascade order need timestamps.
- Template mining is heuristic; very free-form messages may over- or
  under-merge. `--top` and JSON output help inspect.

## Contributing

Issues and pull requests are welcome. Please include a minimal reproduction
(input file or scenario) for bugs, and a failing test for behaviour changes.

```bash
pip install -e . pytest
python -m pytest -q
```

Keep changes small and deterministic: no network calls in tests, no new
runtime dependencies without discussion, and never print secret values in
reports or test output.

## License

MIT. Python ≥ 3.10, zero dependencies.
