"""Log Detective core: parse, template, cluster, and find the root cause.

Zero dependencies. Secrets are redacted before anything is stored for display.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

LEVELS = {"TRACE": 10, "DEBUG": 20, "INFO": 30, "NOTICE": 35, "WARN": 40,
          "WARNING": 40, "ERROR": 50, "ERR": 50, "CRITICAL": 60,
          "FATAL": 60, "PANIC": 60, "ALERT": 60, "EMERG": 60}
CANON = {"WARNING": "WARN", "ERR": "ERROR", "CRITICAL": "FATAL",
         "PANIC": "FATAL", "ALERT": "FATAL", "EMERG": "FATAL", "NOTICE": "INFO"}
NUM_LEVEL = {10: "TRACE", 20: "DEBUG", 30: "INFO", 40: "WARN", 50: "ERROR", 60: "FATAL"}

SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-+/=]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|client[_-]?secret|private[_-]?key)\b(\s*[:=]\s*)[^\s,;\"']+"), r"\1\2[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED-GH-TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED-API-KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b"), "[REDACTED-JWT]"),
    (re.compile(r"(://[^:/@\s]+:)[^@\s]+(@)"), r"\1[REDACTED]\2"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
]

TS_PATTERNS = [
    re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"),
    re.compile(r"(\d{4}/\d{2}/\d{2}[ ]\d{2}:\d{2}:\d{2})"),
    re.compile(r"(\d{2}/\d{2}/\d{4}[ ]\d{2}:\d{2}:\d{2})"),
    re.compile(r"\b(1[5-9]\d{8}|2\d{9})(?:\.\d+)?\b"),  # epoch seconds
]
LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|CRITICAL|FATAL|PANIC|ALERT|EMERG)\b", re.I)
CONTINUATION = re.compile(r"^(\s+|Traceback \(most recent call last\)|Caused by:|at [\w.$]+\(|File \"|\.\.\. \d+ more|goroutine \d+ \[|panic:|\s*File \")")
MARKER_RE = re.compile(r"(?i)\b(deploy(?:ed|ment)?|release|restart(?:ed|ing)?|started|starting|boot|config(?:uration)? (?:loaded|changed|reload)|migration|migrat(?:e|ing|ed)|version|upgrade|rollback|scaled?|shutdown|stopping|listening on)\b")


def redact(text: str) -> tuple[str, int]:
    count = 0
    for pat, repl in SECRET_PATTERNS:
        text, n = pat.subn(repl, text)
        count += n
    return text, count


def parse_ts(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e12:
            v /= 1000.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip().strip("[]()")
    if not s:
        return None
    if re.fullmatch(r"\d{10,13}(?:\.\d+)?", s):
        return parse_ts(float(s))
    iso = s.replace("Z", "+00:00").replace(",", ".", 1) if "T" in s or "-" in s[:5] else s
    try:
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y/%m/%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S",
                "%b %d %H:%M:%S", "%d %b %Y %H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now(timezone.utc).year)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def template_of(message: str) -> str:
    t = message
    t = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", "<uuid>", t)
    t = re.sub(r"https?://\S+", "<url>", t)
    t = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "<ip>", t)
    t = re.sub(r"\b[0-9a-fA-F]{16,}\b", "<hex>", t)
    t = re.sub(r"(?<![\w])/(?:[\w.\-]+/)+[\w.\-]*", "<path>", t)
    t = re.sub(r"'[^']{0,80}'|\"[^\"]{0,80}\"", "<str>", t)
    t = re.sub(r"\b\d+(?:\.\d+)?\s?(?:ms|s|sec|seconds|m|min|minutes|h|kb|mb|gb|%)\b", "<num>", t, flags=re.I)
    t = re.sub(r"\b\d+(?:[.,]\d+)?\b", "<num>", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t[:300]


@dataclass
class Event:
    ts: datetime | None
    level: str
    message: str
    template: str
    source: str = ""
    logger: str = ""
    line_no: int = 0
    stack: bool = False
    redactions: int = 0
    marker: bool = False

    @property
    def severity(self) -> int:
        return LEVELS.get(self.level, 30)

    @property
    def is_error(self) -> bool:
        return self.severity >= 50


def _infer_level(message: str) -> str:
    m = LEVEL_RE.search(message)
    if m:
        return CANON.get(m.group(1).upper(), m.group(1).upper())
    low = message.lower()
    if any(w in low for w in ("panic", "fatal", "segfault", "out of memory", "oom-kill")):
        return "FATAL"
    if any(w in low for w in ("error", "exception", "failed", "failure", "traceback", "refused", "timeout", "timed out", "denied")):
        return "ERROR"
    if any(w in low for w in ("warn", "deprecated", "retrying", "slow query")):
        return "WARN"
    return "INFO"


def _parse_json_line(line: str):
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    ts = None
    for k in ("@timestamp", "timestamp", "time", "ts", "datetime", "date"):
        if k in obj:
            ts = parse_ts(obj[k])
            break
    level = None
    for k in ("level", "severity", "lvl", "levelname", "log.level"):
        if k in obj:
            v = obj[k]
            if isinstance(v, (int, float)):
                # pino: 10 trace .. 60 fatal ; winston numeric differs, clamp
                level = NUM_LEVEL.get(int(v) // 10 * 10, "INFO")
            else:
                level = CANON.get(str(v).upper(), str(v).upper())
                if level not in LEVELS:
                    level = None
            break
    msg = ""
    for k in ("msg", "message", "event", "error", "err", "detail"):
        if obj.get(k):
            msg = str(obj[k]) if not isinstance(obj[k], dict) else str(obj[k].get("message", obj[k]))
            break
    if not msg:
        msg = json.dumps({k: v for k, v in obj.items() if k not in ("level", "time", "timestamp", "ts")})[:300]
    logger = str(obj.get("logger") or obj.get("name") or obj.get("service") or obj.get("component") or "")
    stack = bool(obj.get("stack") or obj.get("stacktrace") or obj.get("exception"))
    return ts, level, msg, logger, stack


def _parse_logfmt(line: str):
    pairs = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line))
    if len(pairs) < 2 or not ({"level", "lvl", "msg", "message"} & set(pairs)):
        return None
    ts = parse_ts(pairs.get("time") or pairs.get("ts") or pairs.get("timestamp"))
    raw = (pairs.get("level") or pairs.get("lvl") or "").strip('"').upper()
    level = CANON.get(raw, raw) if raw in LEVELS else None
    msg = (pairs.get("msg") or pairs.get("message") or line).strip('"')
    return ts, level, msg, pairs.get("logger", pairs.get("service", "")), False


def parse_lines(lines, source: str = "") -> list[Event]:
    events: list[Event] = []
    pending_stack_for: Event | None = None
    for i, raw in enumerate(lines, 1):
        line = raw.rstrip("\n").rstrip()
        if not line.strip():
            continue
        if events and CONTINUATION.match(line) and not LEVEL_RE.search(line[:40]):
            ev = events[-1]
            ev.stack = True
            if ev.severity < 50 and ("Traceback" in line or "panic:" in line):
                ev.level = "ERROR"
            continue
        ts = level = None
        msg, logger, stack = line, "", False
        parsed = None
        if line.lstrip().startswith("{"):
            parsed = _parse_json_line(line.strip())
        if parsed is None and "=" in line:
            parsed = _parse_logfmt(line)
        if parsed:
            ts, level, msg, logger, stack = parsed
        else:
            for pat in TS_PATTERNS:
                m = pat.search(line[:60])
                if m:
                    ts = parse_ts(m.group(1))
                    if ts:
                        msg = (line[:m.start()] + line[m.end():]).strip(" []-|")
                        break
            lm = re.search(r"\[([\w.\-/]+)\]", msg)
            if lm and not LEVEL_RE.fullmatch(lm.group(1)):
                logger = lm.group(1)
            level_match = LEVEL_RE.search(msg[:60])
            if level_match:
                raw_level = level_match.group(1).upper()
                level = CANON.get(raw_level, raw_level)
            msg = re.sub(r"^\[?(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|CRITICAL|FATAL|PANIC)\]?\s*[:\-|]?\s*", "", msg, flags=re.I)
            msg = re.sub(r"^\[[\w.\-/]+\]\s*", "", msg)
        if level is None:
            level = _infer_level(msg)
        clean, redactions = redact(msg.strip())
        if not clean:
            clean = "(empty message)"
        events.append(Event(ts=ts, level=level, message=clean[:500],
                            template=template_of(clean), source=source,
                            logger=logger, line_no=i, stack=stack,
                            redactions=redactions,
                            marker=bool(MARKER_RE.search(clean))))
    return events


@dataclass
class Cluster:
    template: str
    level: str
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    example: str = ""
    sources: Counter = field(default_factory=Counter)
    loggers: Counter = field(default_factory=Counter)
    stack_count: int = 0
    times: list = field(default_factory=list)

    @property
    def id(self) -> str:
        return hashlib.sha1((self.level + "|" + self.template).encode()).hexdigest()[:8]

    @property
    def severity(self) -> int:
        return LEVELS.get(self.level, 30)

    def burst_per_minute(self) -> int:
        ts = sorted(t for t in self.times if t)
        best = j = 0
        for i, t in enumerate(ts):
            while (t - ts[j]).total_seconds() > 60:
                j += 1
            best = max(best, i - j + 1)
        return best

    def trend(self) -> str:
        ts = sorted(t for t in self.times if t)
        if len(ts) < 4:
            return "flat"
        mid = ts[0] + (ts[-1] - ts[0]) / 2
        first = sum(1 for t in ts if t <= mid)
        second = len(ts) - first
        if second > first * 1.5:
            return "rising"
        if first > second * 1.5:
            return "falling"
        return "flat"


def _tokens(template: str) -> set[str]:
    return set(re.findall(r"[a-z][a-z0-9_]+", template.lower()))


def cluster_events(events: list[Event], fuzzy: float = 0.85) -> list[Cluster]:
    clusters: list[Cluster] = []
    by_key: dict[tuple, Cluster] = {}
    buckets: dict[tuple, list[Cluster]] = defaultdict(list)
    for ev in events:
        key = (ev.level, ev.template.lower())
        cl = by_key.get(key)
        if cl is None and fuzzy:
            toks = _tokens(ev.template)
            if len(toks) >= 4:
                seen_cands = []
                for tok in toks:
                    for cand in buckets.get((ev.level, tok), []):
                        if cand not in seen_cands:
                            seen_cands.append(cand)
                for cand in seen_cands:
                    ct = _tokens(cand.template)
                    # Dice coefficient: kinder than Jaccard on short templates
                    if toks and ct and 2 * len(toks & ct) / (len(toks) + len(ct)) >= fuzzy:
                        cl = cand
                        break
        if cl is None:
            cl = Cluster(template=ev.template, level=ev.level, example=ev.message)
            clusters.append(cl)
            by_key[key] = cl
            for tok in _tokens(ev.template):
                buckets[(ev.level, tok)].append(cl)
        cl.count += 1
        cl.sources[ev.source or "-"] += 1
        if ev.logger:
            cl.loggers[ev.logger] += 1
        if ev.stack:
            cl.stack_count += 1
        if ev.ts:
            cl.times.append(ev.ts)
            cl.first = ev.ts if cl.first is None or ev.ts < cl.first else cl.first
            cl.last = ev.ts if cl.last is None or ev.ts > cl.last else cl.last
    return sorted(clusters, key=lambda c: (-c.severity, -c.count))


NICE_BUCKETS = [1, 5, 10, 30, 60, 300, 600, 900, 1800, 3600, 21600, 86400]


def build_timeline(events, bucket_seconds: int | None = None):
    timed = [e for e in events if e.ts]
    if not timed:
        return [], None
    start, end = min(e.ts for e in timed), max(e.ts for e in timed)
    span = max((end - start).total_seconds(), 1)
    if bucket_seconds is None:
        target = span / 24
        bucket_seconds = next((b for b in NICE_BUCKETS if b >= target), 86400)
    n = int(span // bucket_seconds) + 1
    n = min(n, 200)
    buckets = [{"start": None, "total": 0, "errors": 0, "warnings": 0} for _ in range(n)]
    from datetime import timedelta
    for i, b in enumerate(buckets):
        b["start"] = start + timedelta(seconds=i * bucket_seconds)
    for e in timed:
        idx = min(int((e.ts - start).total_seconds() // bucket_seconds), n - 1)
        buckets[idx]["total"] += 1
        if e.is_error:
            buckets[idx]["errors"] += 1
        elif e.severity >= 40:
            buckets[idx]["warnings"] += 1
    # robust anomaly: median + MAD on error counts
    errs = sorted(b["errors"] for b in buckets)
    median = errs[len(errs) // 2] if errs else 0
    mad = sorted(abs(x - median) for x in errs)[len(errs) // 2] if errs else 0
    threshold = median + max(3 * 1.4826 * mad, 3)
    for b in buckets:
        b["anomaly"] = b["errors"] > threshold and b["errors"] >= 3
    return buckets, bucket_seconds


def root_cause(events, clusters, timeline, window_minutes: int = 30):
    errors = [e for e in events if e.is_error]
    if not errors:
        return None
    timed_errors = [e for e in errors if e.ts]
    incident_start = None
    for b in timeline:
        if b.get("anomaly"):
            incident_start = b["start"]
            break
    if incident_start is None and timed_errors:
        incident_start = min(e.ts for e in timed_errors)
    from datetime import timedelta
    window = timedelta(minutes=window_minutes)
    candidates = []
    error_clusters = [c for c in clusters if c.severity >= 50]
    for cl in error_clusters:
        score, reasons = 0.0, []
        if incident_start and cl.first:
            delta_min = (cl.first - incident_start).total_seconds() / 60
            if -window_minutes <= delta_min <= 5:
                pts = 35 * max(0.0, 1 - abs(delta_min) / max(window_minutes, 1))
                score += pts
                reasons.append(f"first seen {abs(delta_min):.0f} min {'before' if delta_min < 0 else 'after'} incident start")
            elif delta_min > 5:
                reasons.append(f"started {delta_min:.0f} min into the incident (likely cascade)")
        # cascade: distinct error clusters first seen shortly after this one
        if cl.first:
            cascade = [c for c in error_clusters if c is not cl and c.first
                       and cl.first < c.first <= cl.first + window]
            if cascade:
                score += min(25, 6 * len(cascade))
                reasons.append(f"{len(cascade)} other error type(s) began within {window_minutes} min after it")
            before = [e for e in events if e.ts and cl.first - window <= e.ts < cl.first]
            markers = [e for e in before if e.marker]
            warns = [e for e in before if e.severity == 40]
            if markers:
                score += 15
                reasons.append(f"preceded by: {markers[-1].message[:90]}")
            if warns:
                score += min(10, 2 * len(warns))
                reasons.append(f"{len(warns)} warning(s) in the {window_minutes} min before it")
        if cl.level == "FATAL":
            score += 10
            reasons.append("fatal severity")
        if cl.stack_count:
            score += 5
            reasons.append(f"{cl.stack_count} stack trace(s) attached")
        score += min(10, math.log10(cl.count + 1) * 5)
        candidates.append({"cluster": cl, "score": round(min(score, 100), 1),
                           "reasons": reasons})
    candidates.sort(key=lambda c: -c["score"])
    return {"incident_start": incident_start, "candidates": candidates[:5]}


def analyze(events: list[Event], window_minutes: int = 30,
            bucket_seconds: int | None = None, top: int = 20) -> dict:
    clusters = cluster_events(events)
    timeline, bucket = build_timeline(events, bucket_seconds)
    rc = root_cause(events, clusters, timeline, window_minutes)
    total = len(events)
    errors = sum(1 for e in events if e.is_error)
    warnings = sum(1 for e in events if e.severity == 40)
    fatals = sum(1 for e in events if e.severity >= 60)
    redactions = sum(e.redactions for e in events)
    error_rate = errors / total if total else 0
    health = 100.0
    health -= min(50, error_rate * 200)
    health -= min(20, fatals * 2)
    health -= min(15, sum(1 for b in timeline if b.get("anomaly")) * 5)
    health -= min(10, len([c for c in clusters if c.severity >= 50]) * 1.5)
    health -= min(5, redactions)
    health = max(0.0, round(health, 1))
    grade = "A" if health >= 90 else "B" if health >= 75 else "C" if health >= 60 else "D" if health >= 40 else "F"
    findings = []
    if redactions:
        findings.append({"code": "LD001", "severity": "high",
                         "message": f"{redactions} secret-like value(s) found in logs and redacted in this report",
                         "fix": "Stop logging credentials; rotate anything that was printed."})
    storms = [c for c in clusters if c.severity >= 50 and c.burst_per_minute() >= 20]
    for c in storms[:3]:
        findings.append({"code": "LD002", "severity": "high",
                         "message": f"Error storm: '{c.template[:80]}' hit {c.burst_per_minute()}/min",
                         "fix": "Add backoff/circuit breaker; fix the upstream cause first."})
    if any(b.get("anomaly") for b in timeline):
        findings.append({"code": "LD003", "severity": "medium",
                         "message": "Error-rate spike detected against the log's own baseline",
                         "fix": "Start at the incident time in the timeline; check deploys/config just before it."})
    if fatals:
        findings.append({"code": "LD004", "severity": "critical",
                         "message": f"{fatals} fatal event(s) present",
                         "fix": "Read the first fatal stack trace; later fatals are usually restarts looping."})
    timed = [e.ts for e in events if e.ts]
    causal = []
    seen = set()
    for e in sorted([e for e in events if e.ts], key=lambda x: x.ts):
        key = (e.level, e.template.lower())
        if e.marker or (e.is_error and key not in seen):
            causal.append(e)
            seen.add(key)
        if len(causal) >= 30:
            break
    return {
        "total": total, "errors": errors, "warnings": warnings, "fatals": fatals,
        "error_rate": round(error_rate, 4), "health": health, "grade": grade,
        "redactions": redactions,
        "levels": dict(Counter(e.level for e in events)),
        "start": min(timed) if timed else None, "end": max(timed) if timed else None,
        "clusters": clusters[:top], "all_clusters": clusters,
        "error_clusters": len([c for c in clusters if c.severity >= 50]),
        "timeline": timeline, "bucket_seconds": bucket,
        "root_cause": rc, "findings": findings, "causal_timeline": causal,
    }


def compare(before: list[Event], after: list[Event]) -> dict:
    b = {(c.level, c.template.lower()): c for c in cluster_events(before) if c.severity >= 40}
    a = {(c.level, c.template.lower()): c for c in cluster_events(after) if c.severity >= 40}
    new = [a[k] for k in a if k not in b]
    resolved = [b[k] for k in b if k not in a]
    changed = []
    for k in a:
        if k in b and a[k].count != b[k].count:
            changed.append({"cluster": a[k], "before": b[k].count, "after": a[k].count,
                            "delta_pct": round((a[k].count - b[k].count) / max(b[k].count, 1) * 100, 1)})
    return {"new": sorted(new, key=lambda c: -c.count),
            "resolved": sorted(resolved, key=lambda c: -c.count),
            "changed": sorted(changed, key=lambda x: -abs(x["delta_pct"]))}
