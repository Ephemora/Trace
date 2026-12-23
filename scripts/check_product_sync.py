#!/usr/bin/env python3
"""Check product branding, technical identifiers, release channel and docs.

The display name is deliberately separate from package/crate/asset identifiers.
This guard compares values across the central product module, metadata and the
active documentation instead of merely looking for a few strings.

CI and release invoke ``--strict-ui`` so stale UI fallbacks cannot bypass the
product guard. The default mode remains available for local metadata-only
checks; strict UI findings belong to the owning frontend change.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

try:  # direct script execution and package-style import both work
    from scripts.check_version_sync import load_toml
except ImportError:  # pragma: no cover - depends on invocation style
    from check_version_sync import load_toml

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_NAME = "TRACE by Ephemora"
EXPECTED_CLI = "trace"
EXPECTED_LICENSE = "FSL-1.1-ALv2"
EXPECTED_NPM_NAME = "ephemora-trace"
EXPECTED_CORE_NAME = "ephemora-core"
EXPECTED_TAURI_ID = "com.ephemora.trace"
EXPECTED_ASSET_PREFIX = "EPHEMORA-TRACE"
OLD_DISPLAY_NAME = "EPHEMORA TRACE"
SEMVER = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def object_value(text: str, object_name: str, key: str) -> str | None:
    match = re.search(
        rf"export\s+const\s+{re.escape(object_name)}\s*=\s*\{{(.*?)\}}\s*as\s*const\s*;",
        text,
        re.S,
    )
    if not match:
        return None
    value = re.search(rf"(?m)^\s*{re.escape(key)}\s*:\s*\"([^\"]+)\"", match.group(1))
    return value.group(1) if value else None


def channel_for_version(version: str) -> str:
    # Build metadata may contain hyphens; only the prerelease part is significant.
    return "beta" if "-" in version.split("+", 1)[0] else "stable"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--strict-ui",
        action="store_true",
        help="also reject stale 0.1.0 fallbacks and missing PRODUCT.name use in UI files",
    )
    parser.add_argument(
        "--prerelease-output",
        action="store_true",
        help="print only the GitHub Actions prerelease output after all checks pass",
    )
    args = parser.parse_args(argv)

    errors: list[str] = []
    product = read("src/lib/product.ts")
    values = {
        key: object_value(product, "PRODUCT", key)
        for key in ("name", "cli", "license", "releaseChannel")
    }
    for key, value in values.items():
        if not value:
            errors.append(f"src/lib/product.ts: missing PRODUCT.{key}")
    if errors:
        for error in errors:
            print(f"FAIL {error}", file=sys.stderr)
        return 1

    name = values["name"]
    cli = values["cli"]
    license_id = values["license"]
    channel = values["releaseChannel"]
    if name != EXPECTED_NAME:
        errors.append(f"PRODUCT.name: expected {EXPECTED_NAME!r}, found {name!r}")
    if cli != EXPECTED_CLI:
        errors.append(f"PRODUCT.cli: expected {EXPECTED_CLI!r}, found {cli!r}")
    if license_id != EXPECTED_LICENSE:
        errors.append(f"PRODUCT.license: expected {EXPECTED_LICENSE!r}, found {license_id!r}")
    if channel not in {"stable", "beta"}:
        errors.append(f"PRODUCT.releaseChannel: invalid channel {channel!r}")

    # Technical identifiers are assertions about stable interfaces, not branding.
    technical = {
        "npmPackage": EXPECTED_NPM_NAME,
        "cargoCore": EXPECTED_CORE_NAME,
        "cargoDesktop": EXPECTED_NPM_NAME,
        "tauriIdentifier": EXPECTED_TAURI_ID,
        "assetPrefix": EXPECTED_ASSET_PREFIX,
        "dataDirectory": ".ephemora-trace",
    }
    for key, expected in technical.items():
        if object_value(product, "TECHNICAL_IDENTIFIERS", key) != expected:
            errors.append(f"TECHNICAL_IDENTIFIERS.{key}: expected {expected!r}")
    for helper in ("releaseChannelForVersion", "releaseChannelForTag"):
        if f"function {helper}" not in product:
            errors.append(f"src/lib/product.ts: missing {helper} helper")

    cargo = load_toml(read("Cargo.toml"))
    workspace_version = cargo.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(workspace_version, str) or not workspace_version:
        errors.append("Cargo.toml: [workspace.package].version is missing")
        workspace_version = ""
    workspace_version_valid = bool(workspace_version and re.fullmatch(SEMVER, workspace_version))
    if workspace_version and not workspace_version_valid:
        errors.append(f"Cargo.toml: invalid workspace semantic version {workspace_version!r}")
    expected_channel = channel_for_version(workspace_version) if workspace_version_valid else ""
    if workspace_version_valid and channel != expected_channel:
        errors.append(
            f"PRODUCT.releaseChannel: version {workspace_version!r} requires {expected_channel!r}, found {channel!r}"
        )

    pkg = json.loads(read("package.json"))
    tauri = json.loads(read("src-tauri/tauri.conf.json"))
    core_manifest = load_toml(read("core/Cargo.toml"))
    desktop_manifest = load_toml(read("src-tauri/Cargo.toml"))
    if pkg.get("name") != EXPECTED_NPM_NAME:
        errors.append(f"package.json name: expected {EXPECTED_NPM_NAME!r}")
    if not str(pkg.get("description", "")).startswith(EXPECTED_NAME):
        errors.append("package.json description: display name is not TRACE by Ephemora")
    if tauri.get("productName") != name:
        errors.append("src-tauri/tauri.conf.json productName does not match PRODUCT.name")
    if tauri.get("identifier") != EXPECTED_TAURI_ID:
        errors.append(f"src-tauri/tauri.conf.json identifier: expected {EXPECTED_TAURI_ID!r}")
    if core_manifest.get("package", {}).get("name") != EXPECTED_CORE_NAME:
        errors.append(f"core/Cargo.toml package name: expected {EXPECTED_CORE_NAME!r}")
    if desktop_manifest.get("package", {}).get("name") != EXPECTED_NPM_NAME:
        errors.append(f"src-tauri/Cargo.toml package name: expected {EXPECTED_NPM_NAME!r}")

    # Current-release docs must name the current version, and only that one:
    # a version bump that updates metadata but not prose is how the README
    # stayed on 0.1.1-beta.1 while the workspace was already 0.1.2-beta.
    # Historical versions stay legal in CHANGELOG.md, so it is not checked here.
    if workspace_version_valid:
        for rel in ("README.md", "docs/INSTALL.md", "SECURITY.md"):
            text = read(rel)
            if workspace_version not in text:
                errors.append(f"{rel}: missing current version {workspace_version!r}")
            for found in set(re.findall(r"(?<![\d.])0\.\d+\.\d+(?:-beta(?:\.\d+)?)?(?![\d.])", text)):
                if found != workspace_version:
                    errors.append(f"{rel}: stale version {found!r} (current: {workspace_version!r})")

    # License and shared UI constants remain connected to the central facts.
    for rel in ("LICENSE.md", "README.md"):
        if license_id not in read(rel):
            errors.append(f"{rel}: missing license {license_id!r}")
    for rel, needle in (
        ("src/components/Shell.tsx", "RELEASE_CHANNEL"),
        ("src/components/UpdateNotice.tsx", "RELEASE_CHANNEL"),
        ("src/pages/Settings.tsx", "CLI_HELP_COMMAND"),
        ("src/pages/Settings.tsx", "LICENSE_ID"),
        ("src/pages/Settings.tsx", "RELEASE_CHANNEL"),
    ):
        if needle not in read(rel):
            errors.append(f"{rel}: missing shared product constant {needle}")
    settings = read("src/pages/Settings.tsx")
    if "ephemora --help" in settings:
        errors.append("src/pages/Settings.tsx: stale ephemora --help command")
    if re.search(r">Apache-2\.0</span>", settings):
        errors.append("src/pages/Settings.tsx: stale unqualified Apache-2.0 chip")

    if args.strict_ui:
        for rel in ("src/components/Shell.tsx", "src/pages/Settings.tsx"):
            text = read(rel)
            if re.search(r"[\"']0\.1\.0[\"']", text):
                errors.append(f"{rel}: stale 0.1.0 UI fallback")
            if "PRODUCT.name" not in text and "PRODUCT_NAME" not in text:
                errors.append(f"{rel}: does not use the central PRODUCT.name/PRODUCT_NAME")

    # Active docs and marketing use the display name. Historical version numbers
    # remain valid changelog entries; the old display spelling does not.
    doc_files = [
        "README.md",
        "SUPPORT.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "docs/README.md",
        "docs/INSTALL.md",
        "docs/ARCHITECTURE.md",
        "docs/API.md",
        "docs/CLI.md",
        "docs/SECURITY.md",
        "docs/DESIGN.md",
        "docs/GLOSSARY.md",
        "docs/SCANNERS.md",
        "marketing/content-plan.md",
        "marketing/posts-launch.md",
        "marketing/posts-followup.md",
        "marketing/replies-bank.md",
    ]
    for rel in doc_files:
        # marketing/ is an ignored local archive, not part of a fresh clone.
        if rel.startswith("marketing/") and not (ROOT / rel).is_file():
            continue
        text = read(rel)
        if name not in text:
            errors.append(f"{rel}: missing display name {name!r}")
        if OLD_DISPLAY_NAME in text:
            errors.append(f"{rel}: stale display name {OLD_DISPLAY_NAME!r}")
        lowered = text.lower()
        if "website/download.html" in text or "download page" in lowered or "download-seite" in lowered:
            errors.append(f"{rel}: stale reference to the removed download page")

    for rel in (
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/workflows/security.yml",
        "scripts/check_contrast.mjs",
        "scripts/check_version_sync.py",
        "package.json",
        "src-tauri/tauri.conf.json",
        "src/lib/product.ts",
    ):
        text = read(rel)
        if OLD_DISPLAY_NAME in text:
            errors.append(f"{rel}: stale display name {OLD_DISPLAY_NAME!r}")

    release = read(".github/workflows/release.yml")
    if (
        "prerelease:" not in release
        or "steps.release-metadata.outputs.prerelease" not in release
        or "--prerelease-output" not in release
    ):
        errors.append("release.yml: prerelease state is not derived from the validated tag guard")
    if EXPECTED_ASSET_PREFIX + "_" not in release:
        errors.append("release.yml: canonical technical asset prefix is missing")

    require_tag = os.environ.get("RELEASE_REQUIRE_TAG") == "1"
    ref_type = os.environ.get("GITHUB_REF_TYPE", "")
    if require_tag and ref_type != "tag":
        errors.append("RELEASE_REQUIRE_TAG=1 requires GITHUB_REF_TYPE=tag")
    if ref_type == "tag" or require_tag:
        tag = os.environ.get("GITHUB_REF_NAME", "")
        if not re.fullmatch(rf"v{SEMVER}", tag):
            errors.append(f"GitHub tag is not v<semver>: {tag!r}")
        elif tag != f"v{workspace_version}":
            errors.append(f"GitHub tag {tag!r} does not match workspace version {workspace_version!r}")
        elif channel_for_version(tag[1:]) != channel:
            errors.append(f"GitHub tag channel does not match PRODUCT.releaseChannel {channel!r}")

    if errors:
        for error in errors:
            print(f"FAIL {error}", file=sys.stderr)
        print(f"\nProduct sync FAILED: {len(errors)} problem(s)", file=sys.stderr)
        return 1

    if args.prerelease_output:
        print(f"prerelease={str(channel == 'beta').lower()}")
    else:
        print(
            f"OK product facts: name={name} cli={cli} license={license_id} "
            f"channel={channel} version={workspace_version} technicalIds=separate"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
