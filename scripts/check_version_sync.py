#!/usr/bin/env python3
"""Check that the release version is identical across all metadata files.

Sources checked (all must match the Cargo workspace version):
  - Cargo.toml                         [workspace.package].version
  - core/Cargo.toml                    inherits `version.workspace = true`
  - src-tauri/Cargo.toml               inherits `version.workspace = true`
  - package.json                       "version"
  - package-lock.json                  root "version" (packages[""].version)
  - src-tauri/tauri.conf.json           "version"
  - website/download.html              CONFIG.VERSION, every hard-coded asset
                                       link (EPHEMORA-TRACE_<version>_…) and
                                       every <span data-version-text> fallback

Exit code 0 when everything matches, 1 otherwise. Standard library only;
uses tomllib on Python 3.11+ and a narrow fallback parser on 3.9/3.10
(e.g. ubuntu-22.04 CI runners) so it runs in CI without extra dependencies.
"""
from __future__ import annotations

import json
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

    # --- Tauri config -------------------------------------------------------
    tauri_conf = json.loads(read_text("src-tauri/tauri.conf.json"))
    expect("src-tauri/tauri.conf.json version", str(tauri_conf.get("version", "")), workspace_version)

    # --- website/download.html ---------------------------------------------
    html = read_text("website/download.html")
    config_versions = re.findall(r'VERSION:\s*"([^"]+)"', html)
    if len(config_versions) != 1:
        errors.append(f"website/download.html: expected exactly one CONFIG.VERSION, found {len(config_versions)}")
    else:
        expect("website/download.html CONFIG.VERSION", config_versions[0], workspace_version)

    asset_versions = re.findall(r"EPHEMORA-TRACE_(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)_", html)
    if not asset_versions:
        errors.append("website/download.html: no hard-coded EPHEMORA-TRACE_<version>_ asset links found")
    else:
        bad = sorted({v for v in asset_versions if v != workspace_version})
        if bad:
            errors.append(f"website/download.html: asset links use unexpected version(s) {bad}; expected {workspace_version!r}")
        else:
            ok_lines.append(f"OK   {'website/download.html asset links':<48} {workspace_version} ({len(asset_versions)} links)")

    fallback_versions = re.findall(r"<span data-version-text>([^<]+)</span>", html)
    if not fallback_versions:
        errors.append("website/download.html: no <span data-version-text> fallbacks found")
    else:
        bad = sorted({v for v in fallback_versions if v != workspace_version})
        if bad:
            errors.append(f"website/download.html: data-version-text fallbacks use {bad}; expected {workspace_version!r}")
        else:
            ok_lines.append(f"OK   {'website/download.html data-version-text':<48} {workspace_version} ({len(fallback_versions)} spans)")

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
