import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from log_detective.cli import main
from log_detective.core import analyze, cluster_events, compare, parse_lines, redact, template_of
from log_detective.render import render_html, render_json, render_markdown, render_table

SECRET = "supersecretvalue123"


def test_plain_parse_and_template():
    ev = parse_lines(["2026-12-27T02:00:00Z ERROR [api] request 123 failed for user 456"])[0]
    assert ev.level == "ERROR" and ev.logger == "api" and ev.ts is not None
    assert ev.template == "request <num> failed for user <num>"


def test_json_and_logfmt_parse():
    ev = parse_lines([
        '{"time":"2026-12-27T02:00:00Z","level":50,"msg":"db down","name":"api"}',
        'time=2026-12-27T02:01:00Z level=warn msg="slow query" service=db',
    ])
    assert [e.level for e in ev] == ["ERROR", "WARN"]
    assert ev[0].logger == "api"


def test_stack_trace_grouped():
    ev = parse_lines([
        "2026-12-27T02:00:00Z ERROR worker crashed",
        "Traceback (most recent call last):",
        '  File "/srv/app.py", line 9, in run',
        "RuntimeError: boom",
    ])
    # last line has no continuation marker and becomes its own inferred error
    assert ev[0].stack is True
    assert len(ev) == 2


def test_secret_redacted_everywhere():
    lines = [f"2026-12-27T02:0{i}:00Z ERROR auth failed api_key={SECRET} for a@b.com"
             for i in range(5)]
    report = analyze(parse_lines(lines))
    for text in (render_table(report), render_json(report),
                 render_markdown(report), render_html(report)):
        assert SECRET not in text and "a@b.com" not in text
    assert report["redactions"] >= 5
    assert any(f["code"] == "LD001" for f in report["findings"])


def test_redact_bearer_and_jwt():
    out, n = redact("Authorization: Bearer abcdefgh12345678 token=xyz")
    assert "abcdefgh" not in out and n >= 1


def test_clustering_numbers_and_uuid():
    lines = [f"2026-12-27T02:00:0{i}Z ERROR order {100+i} failed id=550e8400-e29b-41d4-a716-44665544000{i}"
             for i in range(6)]
    clusters = cluster_events(parse_lines(lines))
    assert len(clusters) == 1 and clusters[0].count == 6


def test_fuzzy_cluster_merge():
    lines = [
        "2026-12-27T02:00:00Z ERROR database connection pool exhausted waiting for checkout",
        "2026-12-27T02:01:00Z ERROR database connection pool exhausted waiting for connection",
        "2026-12-27T02:02:00Z ERROR database connection pool exhausted waiting for checkout now",
    ]
    clusters = cluster_events(parse_lines(lines))
    assert len(clusters) == 1 and clusters[0].count == 3


def test_template_replacements():
    t = template_of("GET https://x.example.com/a from 10.0.0.5:8080 took 250ms id deadbeefdeadbeef99")
    assert "<url>" in t and "<ip>" in t and "<num>" in t


def _incident():
    lines = []
    for m in range(0, 60, 10):
        lines.append(f"2026-12-27T02:{m:02d}:00Z INFO ok request {m}")
    lines.append("2026-12-27T03:00:00Z INFO deploy v9 started")
    lines.append("2026-12-27T03:01:00Z WARN pool size reduced")
    for i in range(25):
        lines.append(f"2026-12-27T03:02:{i:02d}Z ERROR database pool exhausted waiting={i}")
    for i in range(10):
        lines.append(f"2026-12-27T03:05:{i:02d}Z ERROR checkout failed status=503 order={i}")
    return parse_lines(lines)


def test_root_cause_picks_first_not_cascade():
    report = analyze(_incident())
    top = report["root_cause"]["candidates"][0]
    assert "database pool exhausted" in top["cluster"].template
    assert top["score"] > 40
    assert any("deploy" in r or "warning" in r for r in top["reasons"])


def test_timeline_anomaly_and_health():
    report = analyze(_incident())
    assert any(b["anomaly"] for b in report["timeline"])
    assert report["health"] < 90 and report["errors"] == 35


def test_healthy_log():
    lines = [f"2026-12-27T02:{m:02d}:00Z INFO request ok {m}" for m in range(20)]
    report = analyze(parse_lines(lines))
    assert report["health"] >= 90 and report["root_cause"] is None


def test_compare_new_and_resolved():
    before = parse_lines(["2026-12-27T02:00:00Z ERROR old failure 1"])
    after = parse_lines(["2026-12-27T03:00:00Z ERROR brand new failure 2"])
    d = compare(before, after)
    assert len(d["new"]) == 1 and len(d["resolved"]) == 1


def test_html_escapes():
    lines = ["2026-12-27T02:00:00Z ERROR <script>alert(1)</script> broke"]
    out = render_html(analyze(parse_lines(lines)))
    assert "<script>alert" not in out and "&lt;script&gt;" in out


def test_cli_exit_codes(tmp_path, capsys):
    bad = tmp_path / "bad.log"
    bad.write_text("2026-12-27T02:00:00Z ERROR db down\n")
    assert main([str(bad)]) == 1
    assert main([str(bad), "--fail-on", "never"]) == 0
    good = tmp_path / "good.log"
    good.write_text("2026-12-27T02:00:00Z INFO all ok\n")
    capsys.readouterr()
    assert main(["analyze", str(good), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["errors"] == 0
    assert main([str(tmp_path / "missing.log")]) == 2



def test_cli_json_and_compare(tmp_path, capsys):
    a = tmp_path / "a.log"; b = tmp_path / "b.log"
    a.write_text("2026-12-27T02:00:00Z ERROR old failure\n")
    b.write_text("2026-12-27T02:00:00Z ERROR new failure\n")
    assert main(["compare", str(a), str(b), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert len(data["new"]) == 1


def test_cli_html_output(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("2026-12-27T02:00:00Z ERROR db down\n")
    out = tmp_path / "report.html"
    assert main([str(log), "--format", "html", "--output", str(out),
                 "--fail-on", "never"]) == 0
    assert "Log Detective" in out.read_text()
