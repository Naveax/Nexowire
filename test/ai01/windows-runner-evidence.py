"""Verify sanitized runner-only evidence. No database credentials or paths."""
import hashlib
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
def require(ok, name):
    if not ok:
        raise SystemExit("NX13_EVIDENCE_DENIED " + name)

def read(name):
    return (root / name).read_bytes()

exact = json.loads(read("exact.json").decode("utf-8-sig"))
require(exact["scope"] == "WINDOWS_RUNNER_RELIABILITY_ONLY", "scope")
require(all(re.fullmatch(r"[a-f0-9]{40}", exact[k]) for k in ("source", "tree")), "exact")
unit = read("portable-unit.txt").decode("utf-8-sig")
names = ["test_exact_exit_and_separate_streams", "test_timeout",
         "test_descendant_holds_output_without_blocking_parent", "test_missing_executable"]
require(all(len(re.findall(r"(?m)^" + n + r" .* \.\.\. ok\s*$", unit)) == 1 for n in names), "unit_names")
require(re.search(r"(?m)^Ran 4 tests? in [0-9.]+s\s*$", unit) is not None and unit.strip().endswith("OK"), "unit_total")
raw = read("runner-phases.jsonl")
digest = hashlib.sha256(raw).hexdigest()
require(read("runner-phases.sha256").decode("ascii").strip() == digest + "  runner-phases.jsonl", "phase_hash")
rows = [json.loads(line) for line in raw.splitlines()]
i = 0
def take(phase, event):
    global i
    require(i < len(rows), "missing_" + phase)
    row = rows[i]
    i += 1
    require(row.get("phase") == phase and row.get("event") == event, "order_" + phase)
    return row

def check(phase, status, event="CHECK"):
    row = take(phase, event)
    require(row == {"phase": phase, "event": event, "status": status}, "check_" + phase)

def command(phase, tool, timeout, codes=(0,), startup=False):
    begin = take(phase, "BEGIN")
    require(begin == {"phase": phase, "event": "BEGIN", "timeoutSec": timeout, "tool": tool}, "begin_" + phase)
    end = take(phase, "END")
    keys = {"phase", "event", "status", "exitCode", "elapsedMs"}
    if startup:
        keys.add("serverStartedMarker")
    require(set(end) == keys and end["status"] == "EXITED" and type(end["exitCode"]) is int and end["exitCode"] in codes, "end_" + phase)
    require(type(end["elapsedMs"]) is int and 0 <= end["elapsedMs"] <= (timeout + 2) * 1000, "elapsed_" + phase)
    if startup:
        require(type(end["serverStartedMarker"]) is bool, "marker_" + phase)
    return end

check("runner", "DISPOSABLE", "BEGIN")
command("pg.version", "initdb.exe", 8)
version = take("pg.version", "CHECK")
require(set(version) == {"phase", "event", "status"} and re.fullmatch(r"PG_VERSION_[1-9][0-9]+\.[0-9]+", version["status"]), "version")
pg_version = version["status"].removeprefix("PG_VERSION_")
clusters = []
for name in ("primary", "external"):
    command(name + ".initdb", "initdb.exe", 45)
    start = command(name + ".start", "pg_ctl.exe", 30, startup=True)
    for attempt in range(1, 6):
        ready = command(name + ".ready." + str(attempt), "pg_isready.exe", 5, (0, 1, 2))
        if ready["exitCode"] == 0:
            break
    else:
        require(False, "readiness_" + name)
    command(name + ".identity", "psql.exe", 10)
    check(name + ".readiness", "READY_EXACT_DATA_DIR")
    clusters.append({"name": name, "startElapsedMs": start["elapsedMs"], "serverStartedMarker": start["serverStartedMarker"],
                     "readinessAttempts": attempt})
for name in ("primary", "external"):
    command(name + ".server-version", "psql.exe", 10)
    check(name + ".version-match", "SERVER_VERSION_MATCH")
    command(name + ".sql-probe", "psql.exe", 10)
    check(name + ".sql-probe", "SELECT_ONE_MATCH")
check("runner.scope", "RUNNER_ONLY_NO_E2E")
for name in ("primary", "external"):
    command(name + ".cleanup.before", "pg_ctl.exe", 8)
    command(name + ".cleanup.stop", "pg_ctl.exe", 15)
    for attempt in (1, 2):
        command(name + ".cleanup.status." + str(attempt), "pg_ctl.exe", 8, (3,))
        command(name + ".cleanup.port." + str(attempt), "pg_isready.exe", 5, (2,))
    check(name + ".cleanup", "STOP_CONFIRMED")
check("runner.cleanup", "ROOT_REMOVED", "END")
require(i == len(rows), "extra_phase")
result = {"scope": exact["scope"], "source": exact["source"], "tree": exact["tree"],
          "postgresVersion": pg_version, "portableTests": 4, "clusters": clusters,
          "phaseRecords": len(rows), "phaseSha256": digest, "cleanup": "PASS",
          "windowsTerminalE2E": "NOT_RUN", "actualPrimarySettlement": "NOT_RUN",
          "productionAuthorized": False, "historicalLinuxNewCount": 0}
(root / "runner-acceptance.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
print("NX13_RUNNER_ACCEPTANCE " + json.dumps(result, separators=(",", ":")))
