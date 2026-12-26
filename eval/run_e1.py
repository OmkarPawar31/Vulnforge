from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    cmd = [sys.executable, "-m", "pytest", "-q", "tests/unit/test_scope_validator.py"]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    out = {
        "experiment": "E1_scope_validator",
        "ts": datetime.now(UTC).isoformat(),
        "command": " ".join(cmd),
        "returncode": proc.returncode,
        "passed": proc.returncode == 0,
        "stdout_tail": proc.stdout[-2000:],
        "stderr_tail": proc.stderr[-2000:],
    }
    results = ROOT / "eval" / "results"
    results.mkdir(parents=True, exist_ok=True)
    (results / "e1_scope_validator.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
