"""CLI: log-detective [analyze] FILES... | log-detective compare BEFORE AFTER"""
from __future__ import annotations

import argparse
import gzip
import sys

from . import __version__
from .core import LEVELS, analyze, compare, parse_lines, parse_ts
from .render import (render_compare_json, render_compare_table, render_html,
                     render_json, render_markdown, render_table)


def _read(path: str):
    if path == "-":
        return parse_lines(sys.stdin.read().splitlines(), source="stdin")
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh.read().splitlines(), source=path)


def _load(paths):
    events = []
    for p in paths:
        events.extend(_read(p))
    return events


def build_parser():
    p = argparse.ArgumentParser(
        prog="log-detective",
        description="Cluster log errors, find the root cause, render a timeline. "
                    "Secrets are always redacted.")
    p.add_argument("--version", action="version", version=f"log-detective {__version__}")
    sub = p.add_subparsers(dest="cmd")
    a = sub.add_parser("analyze", help="analyze log files (default)")
    a.add_argument("files", nargs="+", help="log files, .gz ok, '-' for stdin")
    a.add_argument("--format", choices=["table", "json", "markdown", "html"], default="table")
    a.add_argument("--output", help="write report to this file instead of stdout")
    a.add_argument("--top", type=int, default=20, help="clusters to show (default 20)")
    a.add_argument("--window", type=int, default=30, help="root-cause window minutes")
    a.add_argument("--bucket", type=int, help="timeline bucket seconds (auto if unset)")
    a.add_argument("--level", choices=sorted(set(LEVELS)), help="minimum level to include")
    a.add_argument("--since", help="only events at/after this ISO time")
    a.add_argument("--until", help="only events at/before this ISO time")
    a.add_argument("--fail-on", choices=["error", "warning", "never"], default="error",
                   help="exit 1 when this severity is present (default error)")
    a.add_argument("--min-health", type=float, help="exit 1 if health score below this")
    c = sub.add_parser("compare", help="what error types are new/gone/changed")
    c.add_argument("before")
    c.add_argument("after")
    c.add_argument("--format", choices=["table", "json"], default="table")
    c.add_argument("--output")
    return p


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in ("analyze", "compare", "-h", "--help", "--version"):
        argv = ["analyze"] + argv
    args = build_parser().parse_args(argv)
    if not args.cmd:
        build_parser().print_help()
        return 2
    try:
        if args.cmd == "compare":
            result = compare(_load([args.before]), _load([args.after]))
            text = render_compare_json(result) if args.format == "json" else render_compare_table(result)
            _emit(text, args.output)
            return 1 if result["new"] else 0
        events = _load(args.files)
    except OSError as exc:
        print(f"log-detective: {exc}", file=sys.stderr)
        return 2
    if args.level:
        floor = LEVELS[args.level]
        events = [e for e in events if e.severity >= floor]
    if args.since:
        since = parse_ts(args.since)
        if since is None:
            print("log-detective: bad --since time", file=sys.stderr)
            return 2
        events = [e for e in events if e.ts and e.ts >= since]
    if args.until:
        until = parse_ts(args.until)
        if until is None:
            print("log-detective: bad --until time", file=sys.stderr)
            return 2
        events = [e for e in events if e.ts and e.ts <= until]
    if not events:
        print("log-detective: no log events found", file=sys.stderr)
        return 2
    report = analyze(events, window_minutes=args.window,
                     bucket_seconds=args.bucket, top=args.top)
    renderer = {"table": render_table, "json": render_json,
                "markdown": render_markdown, "html": render_html}[args.format]
    _emit(renderer(report), args.output)
    if args.min_health is not None and report["health"] < args.min_health:
        return 1
    if args.fail_on == "error" and report["errors"]:
        return 1
    if args.fail_on == "warning" and (report["errors"] or report["warnings"]):
        return 1
    return 0


def _emit(text, output):
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    raise SystemExit(main())
