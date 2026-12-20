#!/usr/bin/env python3
"""Run the debug-only native Tauri smoke scenarios on macOS.

This is deliberately a separate runner from tests/e2e: it starts the real
``ephemora-trace`` binary, not the CLI server or a browser-only Vite page.
Only temporary profiles and process groups owned by this runner are used.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BINARY = ROOT / "target" / "debug" / "ephemora-trace"


@dataclass(frozen=True)
class Case:
    name: str
    scenario: str
    paths: str = "custom"


CASES = [
    Case("startup", "startup"),
    Case("api", "api"),
    Case("api-crash", "api_crash"),
    Case("paths-custom", "paths"),
    Case("paths-data", "paths", "data"),
    Case("paths-default", "paths", "default"),
    Case("lifecycle", "lifecycle"),
    Case("quit", "quit"),
    Case("startup-failure", "startup_failure"),
]


def stop_process_group(process: subprocess.Popen[str]) -> None:
    """Stop only the process group created for this scenario."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def run_case(case: Case, binary: Path, timeout: float) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(
        prefix=f"ephemora-native-{case.name}-",
        dir=os.environ.get("TMPDIR", "/tmp"),
    ) as temporary:
        root = Path(temporary)
        home = root / "home"
        data = root / "data with spaces"
        custom_db = root / "custom db" / "trace.db"
        webkit = root / "webkit-profile"
        home.mkdir()
        data.mkdir()
        custom_db.parent.mkdir()

        env = os.environ.copy()
        for key in list(env):
            if key.startswith("EPHEMORA_NATIVE_E2E"):
                del env[key]
        env.pop("EPHEMORA_DATA_DIR", None)
        env.pop("EPHEMORA_DB", None)
        env["HOME"] = str(home)
        env["EPHEMORA_DATA_DIR"] = str(data)
        env["EPHEMORA_DB"] = str(custom_db)
        env["EPHEMORA_NATIVE_E2E"] = "1"
        env["EPHEMORA_NATIVE_E2E_SCENARIO"] = case.scenario
        env["EPHEMORA_NATIVE_E2E_APP_DATA"] = str(webkit)

        expected_data = data
        expected_db = custom_db
        if case.paths == "data":
            env.pop("EPHEMORA_DB", None)
            expected_db = data / "trace.db"
        elif case.paths == "default":
            env.pop("EPHEMORA_DATA_DIR", None)
            env.pop("EPHEMORA_DB", None)
            expected_data = home / ".ephemora-trace"
            expected_db = expected_data / "trace.db"
        env["EPHEMORA_NATIVE_E2E_EXPECT_DATA_DIR"] = str(expected_data)
        env["EPHEMORA_NATIVE_E2E_EXPECT_DB_PATH"] = str(expected_db)

        log_path = root / "app.log"
        with log_path.open("w+") as log:
            process = subprocess.Popen(
                [str(binary)],
                cwd=ROOT,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            timed_out = False
            try:
                try:
                    return_code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    return_code = None
            finally:
                # Also clean up WebKit children if the main process exited
                # before its process group did.
                stop_process_group(process)
            log.flush()
            log.seek(0)
            output = log.read()

        if timed_out:
            passed = False
            detail = f"timeout after {timeout:g}s"
        elif case.scenario == "api_crash":
            passed = (
                return_code == 1
                and "NATIVE_E2E api_crash ready" in output
                and "desktop API server task stopped without an error" in output
            )
            detail = f"exit={return_code}"
        elif case.scenario == "quit":
            passed = return_code == 0 and "NATIVE_E2E quit close-requested" in output
            detail = f"exit={return_code}"
        elif case.scenario == "startup_failure":
            passed = return_code == 0 and "NATIVE_E2E startup_failure no-window ok" in output
            detail = f"exit={return_code}"
        else:
            passed = return_code == 0 and f"NATIVE_E2E {case.scenario} ok" in output
            detail = f"exit={return_code}"

        native_lines = [
            line
            for line in output.splitlines()
            if "NATIVE_E2E" in line
            or "Desktop initialization" in line
            or "desktop API server" in line
        ]
        report = f"{case.name}: {'PASS' if passed else 'FAIL'} ({detail})"
        if native_lines:
            report += "\n  " + "\n  ".join(native_lines)
        if not passed and output.strip() and not native_lines:
            report += "\n" + output.rstrip()
        return passed, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--no-build", action="store_true", help="use the existing debug binary")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--only", action="append", choices=[case.name for case in CASES])
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()

    if args.list:
        for case in CASES:
            print(f"{case.name}: {case.scenario}")
        return 0

    binary = args.binary
    if not binary.is_absolute():
        binary = ROOT / binary
    binary = binary.resolve()
    if not args.no_build:
        subprocess.run(
            ["cargo", "build", "-p", "ephemora-trace", "--locked"],
            cwd=ROOT,
            check=True,
        )
    if not binary.is_file():
        print(f"native binary not found: {binary}", file=sys.stderr)
        return 2

    selected = args.only or [case.name for case in CASES]
    cases = [case for case in CASES if case.name in selected]
    unknown = set(selected) - {case.name for case in cases}
    if unknown:
        print(f"unknown cases: {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2

    failed = 0
    for case in cases:
        passed, report = run_case(case, binary, args.timeout)
        print(report, flush=True)
        failed += 0 if passed else 1
    print(f"native E2E: {len(cases) - failed}/{len(cases)} scenarios passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
