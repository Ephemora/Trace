#!/usr/bin/env python3
"""Check that the release version is identical across all metadata files.

Sources checked (all must match the Cargo workspace version):
  - Cargo.toml                         [workspace.package].version
  - core/Cargo.toml                    inherits `version.workspace = true`
  - src-tauri/Cargo.toml               inherits `version.workspace = true`
  - package.json                       "version"
  - package-lock.json                  root "version" (packages[""].version)
  - Cargo.lock                         ephemora-core/ephemora-trace package versions
  - src-tauri/tauri.conf.json           "version"
  - GitHub tag environment             GITHUB_REF_NAME must match Cargo.toml
                                       when GITHUB_REF_TYPE=tag; release jobs also
                                       set RELEASE_REQUIRE_TAG=1 to require it

Exit code 0 when everything matches, 1 otherwise. Standard library only;
uses tomllib on Python 3.11+ and a narrow fallback parser on 3.9/3.10
(e.g. ubuntu-22.04 CI runners) so it runs in CI without extra dependencies.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None

ROOT = Path(__file__).resolve().parent.parent


def load_toml(text: str) -> dict:
    """Parse the TOML shapes this script reads.

    Full parser on 3.11+; on older interpreters a narrow fallback that handles
    `key = "string" | true | number` lines, tables and dotted keys — exactly
    what Cargo manifests use for workspace version inheritance.
    """
    if tomllib is not None:
        return tomllib.loads(text)
    root: dict = {}
    current = root
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = root
            for part in line[1:-1].split("."):
                current = current.setdefault(part.strip(), {})
            continue
        key, sep, val = line.partition("=")
        if not sep or '"' in key:
            continue
        val = val.split("#", 1)[0].strip()
        if val == "true":
            parsed: object = True
        elif val == "false":
            parsed = False
        elif val.startswith('"') and val.endswith('"') and len(val) >= 2:
            parsed = val[1:-1]
        else:
            parsed = val
        target = current
        parts = [p.strip() for p in key.strip().split(".")]
        for part in parts[:-1]:
            nxt = target.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                target[part] = nxt
            target = nxt
        target[parts[-1]] = parsed
    return root


def fail(msg: str) -> None:
    print(f"FAIL {msg}", file=sys.stderr)
    raise SystemExit(1)


def read_text(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        fail(f"{rel}: file not found")
    return path.read_text(encoding="utf-8")


def main() -> int:
    errors: list[str] = []
    ok_lines: list[str] = []

    def expect(label: str, value: str, expected: str) -> None:
        if value == expected:
            ok_lines.append(f"OK   {label:<48} {value}")
        else:
            errors.append(f"{label}: expected {expected!r} (from Cargo.toml), found {value!r}")

    # --- Cargo workspace (source of truth) ---------------------------------
    cargo = load_toml(read_text("Cargo.toml"))
    workspace_version = cargo.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(workspace_version, str) or not workspace_version:
        fail("Cargo.toml: [workspace.package].version is missing")
    ok_lines.append(f"OK   {'Cargo.toml [workspace.package].version':<48} {workspace_version}")

    for rel in ("core/Cargo.toml", "src-tauri/Cargo.toml"):
        manifest = load_toml(read_text(rel))
        package = manifest.get("package", {})
        if package.get("version") != {"workspace": True}:
            errors.append(f"{rel}: package.version must inherit the workspace version (`version.workspace = true`)")
        else:
            ok_lines.append(f"OK   {rel + ' (version.workspace = true)':<48} {workspace_version}")

    # --- package.json / package-lock.json ----------------------------------
    pkg = json.loads(read_text("package.json"))
    expect("package.json version", str(pkg.get("version", "")), workspace_version)

    lock = json.loads(read_text("package-lock.json"))
    lock_root = lock.get("packages", {}).get("", {})
    expect("package-lock.json root version", str(lock_root.get("version", "")), workspace_version)
    expect("package-lock.json top-level version", str(lock.get("version", "")), workspace_version)
    expect("package-lock.json root name", str(lock_root.get("name", "")), str(pkg.get("name", "")))
    expect("package-lock.json top-level name", str(lock.get("name", "")), str(pkg.get("name", "")))

    # --- Tauri config -------------------------------------------------------
    tauri_conf = json.loads(read_text("src-tauri/tauri.conf.json"))
    expect("src-tauri/tauri.conf.json version", str(tauri_conf.get("version", "")), workspace_version)

    # --- Cargo.lock workspace packages --------------------------------------
    # Parse package blocks with regex so the Python 3.9/3.10 fallback also works.
    cargo_lock = read_text("Cargo.lock")
    lock_packages: dict[str, str] = {}
    for block in re.findall(r"\[\[package\]\](.*?)(?=\[\[package\]\]|\Z)", cargo_lock, re.S):
        name_match = re.search(r'^name = "([^"]+)"', block, re.M)
        version_match = re.search(r'^version = "([^"]+)"', block, re.M)
        if name_match and version_match:
            lock_packages[name_match.group(1)] = version_match.group(1)
    for package_name in ("ephemora-core", "ephemora-trace"):
        if package_name not in lock_packages:
            errors.append(f"Cargo.lock: missing package entry for {package_name}")
        else:
            expect(f"Cargo.lock {package_name} version", lock_packages[package_name], workspace_version)

    # --- tag metadata (release workflow only) --------------------------------
    # A normal local/CI run checks files only. Release jobs set RELEASE_REQUIRE_TAG=1
    # so an absent or misleading tag environment can never produce a green gate.
    semver = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    require_tag = os.environ.get("RELEASE_REQUIRE_TAG") == "1"
    ref_type = os.environ.get("GITHUB_REF_TYPE", "")
    if require_tag and ref_type != "tag":
        errors.append("RELEASE_REQUIRE_TAG=1 requires GITHUB_REF_TYPE=tag")
    if ref_type == "tag" or require_tag:
        tag = os.environ.get("GITHUB_REF_NAME", "")
        if not re.fullmatch(rf"v{semver}", tag):
            errors.append(f"GitHub tag must be v<semver>, found {tag!r}")
        else:
            expect("GitHub tag version", tag[1:], workspace_version)

    if errors:
        for line in errors:
            print(f"FAIL {line}", file=sys.stderr)
        print(f"\nVersion sync FAILED: {len(errors)} problem(s)", file=sys.stderr)
        return 1

    for line in ok_lines:
        print(line)
    print(f"\nVersion sync OK: all metadata report {workspace_version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
