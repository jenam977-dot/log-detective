"""Generate the synthetic demo incident in examples/app.log (deterministic)."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

start = datetime(2026, 12, 27, 2, 0, tzinfo=timezone.utc)
lines = []
def log(minutes, level, msg, seconds=0):
    ts = start + timedelta(minutes=minutes, seconds=seconds)
    lines.append(f"{ts:%Y-%m-%dT%H:%M:%SZ} {level} [api] {msg}")

for m in range(0, 60, 5):
    log(m, "INFO", f"request handled path=/items/{1000+m} status=200 duration={40+m}ms")
log(58, "INFO", "deploy v2.4.1 started")
log(59, "WARN", "config loaded: database pool size reduced to 5")
log(60, "ERROR", "database connection pool exhausted waiting=37 timeout=5000ms")
for i in range(30):
    log(61, "ERROR", f"database connection pool exhausted waiting={30+i} timeout=5000ms", seconds=i)
for i in range(18):
    log(63, "ERROR", f"request failed path=/checkout/{500+i} status=503 upstream=db", seconds=i * 2)
for i in range(9):
    log(65, "ERROR", f"payment gateway timeout after {2000+i*10}ms order={9000+i}", seconds=i * 3)
log(66, "ERROR", "worker crashed with exception")
lines.append("Traceback (most recent call last):")
lines.append('  File "/srv/app/worker.py", line 88, in run')
lines.append("    raise RuntimeError('pool closed')")
log(70, "INFO", "restarting service, pool size restored to 50")
for m in range(72, 95, 5):
    log(m, "INFO", f"request handled path=/items/{2000+m} status=200 duration={35+m}ms")

Path(__file__).with_name("app.log").write_text("\n".join(lines) + "\n")
print(f"wrote {len(lines)} lines")
