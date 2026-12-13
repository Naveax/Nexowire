"""Disposable runner process supervision; no inherited output pipes or raw public logs."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def receipt(journal, phase, event, **fields):
    row = {"phase": phase, "event": event, **fields}
    with journal.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, separators=(",", ":")) + "\n")
        stream.flush()
    print("NX12_PHASE " + json.dumps(row, separators=(",", ":")), flush=True)


def run_command(executable, args, cwd, stdout, stderr, timeout, kill_tree=False):
    """Wait for the exact child, not EOF from a pipe inherited by a daemon."""
    start = time.monotonic()
    result = {"status": "START_FAILED", "exitCode": None, "elapsedMs": 0}
    proc = None
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            proc = subprocess.Popen([executable, *args], cwd=cwd, stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, close_fds=True)
            try:
                result.update(status="EXITED", exitCode=proc.wait(timeout=timeout))
            except subprocess.TimeoutExpired:
                result["status"] = "TIMEOUT"
                if kill_tree and os.name == "nt" and proc.poll() is None:
                    # Only this disposable E2E process tree; never a name/global kill.
                    try:
                        subprocess.run([str(Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"),
                                        "/PID", str(proc.pid), "/T", "/F"],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=8, check=False)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                if proc.poll() is None:
                    proc.kill()
                try:
                    result["exitCode"] = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    result["status"] = "TERMINATION_UNCONFIRMED"
    except OSError:
        result["status"] = "PROCESS_IO_FAILED" if proc is not None else "START_FAILED"
    finally:
        result["elapsedMs"] = round((time.monotonic() - start) * 1000)
    return result


def sanitized_sqlstate(stderr):
    """Accept only a SQLSTATE-only psql error line, never its path or message."""
    try:
        with stderr.open("rb") as stream:
            raw = stream.read(65536)
        states = set(re.findall(rb"(?m)^(?:psql:[^\r\n]*?:[ ]*)?ERROR:[ ]+([0-9A-Z]{5})[ ]*\r?$", raw))
        if len(states) == 1:
            return next(iter(states)).decode("ascii")
    except OSError:
        pass
    return None


def main():
    if (os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.environ.get("RUNNER_OS") != "Windows"):
        raise SystemExit("NX12_DISPOSABLE_HOST_REQUIRED")
    spec_path = Path(sys.argv[1]).resolve(strict=True)
    root = spec_path.parent
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if root.parent != temp or not root.name.startswith("nx11-pg-") or (root / "fixture.marker").read_text().strip() != "NX11_DISPOSABLE_ONLY":
        raise SystemExit("NX12_DISPOSABLE_ROOT_REQUIRED")
    spec = json.loads(spec_path.read_text(encoding="utf-8-sig"))
    phase = spec["phase"]
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", phase) or not 1 <= spec["timeout"] <= 240:
        raise SystemExit("NX12_COMMAND_SPEC_DENIED")
    executable = Path(spec["exe"]).resolve(strict=True)
    if executable.name.lower() not in {"initdb.exe", "pg_ctl.exe", "pg_isready.exe", "psql.exe", "python.exe"}:
        raise SystemExit("NX12_COMMAND_DENIED")
    if spec["killTree"] and executable.name.lower() != "python.exe":
        raise SystemExit("NX12_TREE_SCOPE_DENIED")
    stem = spec_path.with_suffix("")
    journal = Path(spec["journal"])
    receipt(journal, phase, "BEGIN", timeoutSec=spec["timeout"], tool=executable.name.lower())
    result = run_command(str(executable), spec["args"], spec["cwd"], stem.with_suffix(".out"),
                         stem.with_suffix(".err"), spec["timeout"], spec["killTree"])
    # Only non-secret classifications; never expose PostgreSQL log text.
    if executable.name.lower() == "pg_ctl.exe" and spec["args"][-1:] == ["start"]:
        try:
            with stem.with_suffix(".out").open("rb") as stream:
                result["serverStartedMarker"] = b"server started" in stream.read(65536).splitlines()
        except OSError:
            result["serverStartedMarker"] = None
    if executable.name.lower() == "psql.exe" and result["status"] == "EXITED" and result["exitCode"] != 0:
        result["sqlState"] = sanitized_sqlstate(stem.with_suffix(".err"))
    receipt(journal, phase, "END", **result)
    stem.with_suffix(".result").write_text(json.dumps(result), encoding="utf-8")


if __name__ == "__main__":
    main()
