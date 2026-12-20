#!/usr/bin/env python3
"""Verify the exact release asset set and its SHA-256 checksums.

The input checksum file and all assets must be regular files in one directory.
The script validates the independent JSON manifest, copies only the declared
files into a fresh temporary staging directory using no-follow operations,
and then verifies the staged checksum entries with hashlib.  It never follows
an asset or checksum symlink and never trusts the checksum file's asset list
as the expected release set.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile

if __package__:
    from .check_release_artifacts import (
        DEFAULT_MANIFEST,
        ArtifactError,
        Manifest,
        load_manifest,
        read_text_nofollow,
        sha256_nofollow,
        stage_release_directory,
        validate_flat_name,
    )
else:
    from check_release_artifacts import (
        DEFAULT_MANIFEST,
        ArtifactError,
        Manifest,
        load_manifest,
        read_text_nofollow,
        sha256_nofollow,
        stage_release_directory,
        validate_flat_name,
    )

DIGEST = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?([^\r\n]+)$")


def _parse_checksums(text: str, manifest: Manifest) -> dict[str, str]:
    expected = set(manifest.asset_names)
    found: dict[str, str] = {}
    errors: list[str] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = DIGEST.fullmatch(line)
        if not match:
            errors.append(f"SHA256SUMS.txt:{line_number}: malformed checksum line")
            continue
        digest, name = match.group(1).lower(), match.group(2)
        try:
            validate_flat_name(name, f"SHA256SUMS.txt:{line_number} asset name")
        except ArtifactError as exc:
            errors.append(str(exc))
            continue
        if name not in expected:
            errors.append(
                f"SHA256SUMS.txt:{line_number}: unexpected asset: {name}"
            )
            continue
        if name in found:
            errors.append(f"SHA256SUMS.txt:{line_number}: duplicate asset: {name}")
            continue
        found[name] = digest

    for name in sorted(expected - found.keys()):
        errors.append(f"missing checksum entry: {name}")
    if not found:
        errors.append("SHA256SUMS.txt: no checksum entries")
    if errors:
        raise ArtifactError("\n".join(errors))
    return found


def verify(checksum_path: str, manifest_path: str = DEFAULT_MANIFEST) -> int:
    """Verify one release directory and return its exact asset count."""
    manifest = load_manifest(manifest_path)
    # abspath normalizes spelling only; it does not resolve symlinks.  Every
    # subsequent file open uses lstat/O_NOFOLLOW and staging uses dir_fd.
    checksum_path = os.path.abspath(os.fspath(checksum_path))
    if os.path.basename(checksum_path) != manifest.checksum_file:
        raise ArtifactError(
            f"checksum file must be named {manifest.checksum_file}: {checksum_path}"
        )
    source_directory = os.path.dirname(checksum_path)

    with tempfile.TemporaryDirectory(prefix="ephemora-checksums-") as staging:
        stage_release_directory(
            source_directory,
            staging,
            manifest,
            checksum_mode="required",
        )
        staged_sums = os.path.join(staging, manifest.checksum_file)
        checksums = _parse_checksums(
            read_text_nofollow(staged_sums, "staged checksum file"), manifest
        )
        errors: list[str] = []
        for name in manifest.asset_names:
            actual = sha256_nofollow(
                os.path.join(staging, name), f"staged asset {name}"
            )
            if actual != checksums[name]:
                errors.append(
                    f"checksum mismatch: {name}: expected {checksums[name]}, "
                    f"got {actual}"
                )
        if errors:
            raise ArtifactError("\n".join(errors))
    return len(checksums)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checksum_file", help="path to SHA256SUMS.txt")
    parser.add_argument("--manifest", default=DEFAULT_MANIFEST)
    args = parser.parse_args(argv)
    try:
        count = verify(args.checksum_file, args.manifest)
    except (ArtifactError, OSError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    print(
        f"OK checksums: {count} assets verified against the independent "
        "manifest in fresh no-follow staging with hashlib"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
