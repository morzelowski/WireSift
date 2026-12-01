"""Verify the soak command's normal desktop, measurement, and cleanup paths."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main() -> None:
    engine = os.environ.get("WIRESIFT_TEST_HTTP_ENGINE", "python")
    with tempfile.TemporaryDirectory(prefix="wiresift-soak-smoke-") as directory:
        output = subprocess.run(
            [sys.executable, "-m", "benchmarks.soak", "--profile", "pilot", "--pilot-seconds", "3",
             "--http-engine", engine, "--scratch", directory],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if output.returncode:
            raise AssertionError(output.stderr or output.stdout)
        report = json.loads(output.stdout)
        assert not report["interruptions"] and not report["interrupted"]
        assert report["settings"]["profile"] == "pilot" and report["settings"]["http_engine"] == engine
        assert report["load"]["offered"] == 300
        persisted = report["persistence"]
        assert persisted["persisted_measured_rows"] >= report["load"]["completed"] > 0
        assert persisted["successful_unpersisted"] == persisted["persisted_duplicates"] == persisted["unrecognized_rows"] == 0
        assert report["capture"]["saved"] == persisted["persisted_measured_rows"]
        assert report["memory"]["run"]["observed_samples"] > 0
        assert report["memory"]["run"]["p95_kib"] > 0
        assert all(gate is None for gate in report["release_criteria"].values())
        assert not tuple(Path(directory).iterdir())
    print(f"Verified the {engine} desktop soak pilot, resident memory and saved exchanges.")


if __name__ == "__main__":
    main()
