#!/usr/bin/env python3
"""Validate and stage the exact, independently declared release asset set.

The JSON manifest is deliberately independent of Tauri and ``release.yml``.
It is the policy for names, versions, architectures, extensions and the RPM
channel.  All filesystem checks use ``lstat``/no-follow operations; staging
requires an absent or empty destination and never copies a symlink.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

ASSET_PREFIX = "EPHEMORA-TRACE"
DEFAULT_MANIFEST = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "release_artifacts.json"
)
SEMVER = re.compile(
    r"\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
# Canonical release names are deliberately space-free and cannot be options or
# path traversals when passed to filesystem APIs or shell tools.
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
FIELD_NAME = re.compile(r"^[A-Za-z0-9_-]+$")
SUFFIX_NAME = re.compile(r"^[A-Za-z0-9_-]*$")
EXTENSION_NAME = re.compile(r"^\.[A-Za-z0-9]+$")
CHECKSUM_MODES = {"absent", "allowed", "required"}
PLATFORM_ARCHITECTURES = {
    "macos": {"aarch64", "x64"},
    "windows": {"x64"},
    "linux": {"amd64"},
}
PLATFORM_EXTENSIONS = {
    "macos": {".dmg"},
    "windows": {".msi", ".exe"},
    "linux": {".AppImage", ".deb", ".rpm"},
}


class ArtifactError(Exception):
    """A release artifact policy or filesystem validation failure."""


@dataclass(frozen=True)
class Asset:
    name: str
    platform: str
    architecture: str
    extension: str
    suffix: str


@dataclass(frozen=True)
class Manifest:
    version: str
    checksum_file: str
    assets: tuple[Asset, ...]
    rpm_published: bool
    rpm_reason: str

    @property
    def asset_names(self) -> tuple[str, ...]:
        return tuple(asset.name for asset in self.assets)


def validate_flat_name(value: object, label: str) -> str:
    """Return a safe flat filename or raise an artifact policy error."""
    if not isinstance(value, str) or not SAFE_NAME.fullmatch(value):
        raise ArtifactError(
            f"{label} must be a flat, space-free filename without path separators"
        )
    return value


def _no_follow_flag() -> int:
    if not hasattr(os, "O_NOFOLLOW"):
        raise ArtifactError("secure artifact handling requires O_NOFOLLOW support")
    return os.O_NOFOLLOW


@contextmanager
def _open_regular_nofollow(path: str, label: str) -> Iterator[int]:
    """Open one regular file without following its final symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | _no_follow_flag())
    except OSError as exc:
        raise ArtifactError(
            f"{label}: cannot open {path!r} without following links: {exc}"
        ) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ArtifactError(f"{label}: not a regular file: {path}")
        yield fd
    finally:
        os.close(fd)


def read_bytes_nofollow(path: str, label: str, max_bytes: int = 1024 * 1024) -> bytes:
    """Read a bounded regular file without following a final symlink."""
    chunks: list[bytes] = []
    total = 0
    with _open_regular_nofollow(path, label) as fd:
        while True:
            chunk = os.read(fd, 64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ArtifactError(f"{label}: file exceeds {max_bytes} bytes")
            chunks.append(chunk)
    return b"".join(chunks)


def read_text_nofollow(path: str, label: str) -> str:
    try:
        return read_bytes_nofollow(path, label).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ArtifactError(f"{label}: file is not valid UTF-8") from exc


def sha256_nofollow(path: str, label: str) -> str:
    """Hash a regular file without following its final symlink."""
    digest = hashlib.sha256()
    with _open_regular_nofollow(path, label) as fd:
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _ensure_real_directory(path: str, label: str) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ArtifactError(f"{label}: cannot inspect directory {path!r}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ArtifactError(f"{label}: symlink directory rejected: {path}")
    if not stat.S_ISDIR(info.st_mode):
        raise ArtifactError(f"{label}: not a directory: {path}")


def _open_directory_nofollow(path: str, label: str) -> int:
    if not hasattr(os, "O_DIRECTORY"):
        raise ArtifactError("secure staging requires O_DIRECTORY support")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | _no_follow_flag())
    except OSError as exc:
        raise ArtifactError(
            f"{label}: cannot open directory without following links: {path}: {exc}"
        ) from exc
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise ArtifactError(f"{label}: not a directory: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def _require_dir_fd_support() -> None:
    if os.open not in os.supports_dir_fd:
        raise ArtifactError("secure staging requires dir_fd support")


def _open_entry_nofollow(
    directory_fd: int, name: str, flags: int, label: str, mode: int | None = None
) -> int:
    try:
        if mode is None:
            return os.open(
                name, flags | _no_follow_flag(), dir_fd=directory_fd
            )
        return os.open(
            name, flags | _no_follow_flag(), mode, dir_fd=directory_fd
        )
    except OSError as exc:
        raise ArtifactError(f"{label}: cannot open {name!r} safely: {exc}") from exc


def _copy_entry(source_fd: int, destination_fd: int, name: str) -> None:
    """Copy one entry using dir_fd and no-follow opens, with identity checks."""
    try:
        before = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
    except OSError as exc:
        raise ArtifactError(f"staging: cannot lstat {name!r}: {exc}") from exc
    if stat.S_ISLNK(before.st_mode):
        raise ArtifactError(f"staging: symlink rejected: {name}")
    if not stat.S_ISREG(before.st_mode):
        raise ArtifactError(f"staging: non-regular asset rejected: {name}")

    source_file_fd = _open_entry_nofollow(
        source_fd, name, os.O_RDONLY, f"staging source {name}"
    )
    try:
        opened = os.fstat(source_file_fd)
        if not stat.S_ISREG(opened.st_mode) or (
            before.st_dev,
            before.st_ino,
        ) != (opened.st_dev, opened.st_ino):
            raise ArtifactError(f"staging: file changed while opening: {name}")

        destination_file_fd = _open_entry_nofollow(
            destination_fd,
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            f"staging destination {name}",
            mode=0o600,
        )
        try:
            with os.fdopen(source_file_fd, "rb") as source:
                source_file_fd = -1
                with os.fdopen(destination_file_fd, "wb") as destination:
                    destination_file_fd = -1
                    shutil.copyfileobj(source, destination)
        finally:
            if destination_file_fd >= 0:
                os.close(destination_file_fd)
    finally:
        if source_file_fd >= 0:
            os.close(source_file_fd)


def inspect_directory(
    directory: str, manifest: Manifest, *, checksum_mode: str = "required"
) -> dict[str, os.stat_result]:
    """Return regular entries only when the directory exactly matches policy.

    ``checksum_mode='absent'`` is for pre-hashing staging, ``'allowed'``
    permits an optional checksum file, and ``'required'`` requires it.  Every
    directory entry, including hidden and unexpected entries, is inspected.
    """
    if checksum_mode not in CHECKSUM_MODES:
        raise ArtifactError(f"invalid checksum mode: {checksum_mode}")
    directory = os.fspath(directory)
    _ensure_real_directory(directory, "artifact directory")
    expected = set(manifest.asset_names)
    if checksum_mode != "absent":
        expected.add(manifest.checksum_file)

    actual: dict[str, os.stat_result] = {}
    errors: list[str] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    errors.append(f"cannot lstat {entry.name}: {exc}")
                    continue
                if stat.S_ISLNK(info.st_mode):
                    errors.append(f"symlink rejected: {entry.name}")
                    continue
                if not stat.S_ISREG(info.st_mode):
                    errors.append(f"non-regular asset rejected: {entry.name}")
                    continue
                actual[entry.name] = info
    except OSError as exc:
        raise ArtifactError(f"cannot enumerate {directory!r}: {exc}") from exc

    for name in sorted(expected - actual.keys()):
        errors.append(f"missing asset: {name}")
    for name in sorted(actual.keys() - expected):
        if name.lower().endswith(".rpm") and not manifest.rpm_published:
            errors.append(f"RPM is not published by policy: {name}")
        else:
            errors.append(f"unexpected asset: {name}")
    if errors:
        raise ArtifactError("\n".join(errors))
    return actual


def prepare_staging_directory(directory: str) -> None:
    """Create or accept only an empty, real staging directory."""
    directory = os.fspath(directory)
    try:
        os.makedirs(directory, mode=0o700, exist_ok=False)
    except FileExistsError:
        pass
    except OSError as exc:
        raise ArtifactError(
            f"cannot create staging directory {directory!r}: {exc}"
        ) from exc
    _ensure_real_directory(directory, "staging directory")
    try:
        with os.scandir(directory) as entries:
            if next(entries, None) is not None:
                raise ArtifactError(
                    f"staging directory must be absent or empty: {directory}"
                )
    except OSError as exc:
        raise ArtifactError(
            f"cannot inspect staging directory {directory!r}: {exc}"
        ) from exc


def stage_release_directory(
    source: str,
    destination: str,
    manifest: Manifest,
    *,
    checksum_mode: str = "required",
) -> None:
    """Validate a source and copy exactly its policy files into fresh staging."""
    source_entries = inspect_directory(
        source, manifest, checksum_mode=checksum_mode
    )
    prepare_staging_directory(destination)
    _require_dir_fd_support()

    source_fd = _open_directory_nofollow(source, "staging source directory")
    try:
        destination_fd = _open_directory_nofollow(
            destination, "staging destination directory"
        )
        try:
            names = list(manifest.asset_names)
            if manifest.checksum_file in source_entries:
                names.append(manifest.checksum_file)
            for name in names:
                _copy_entry(source_fd, destination_fd, name)
        finally:
            os.close(destination_fd)
    finally:
        os.close(source_fd)

    final_mode = (
        "required" if manifest.checksum_file in source_entries else "absent"
    )
    inspect_directory(destination, manifest, checksum_mode=final_mode)


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ArtifactError(f"manifest contains duplicate JSON key: {key}")
        result[key] = value
    return result


def load_manifest(path: str = DEFAULT_MANIFEST) -> Manifest:
    """Load and strictly validate the independent release policy manifest."""
    path = os.fspath(path)
    text = read_text_nofollow(path, "release manifest")
    try:
        data = json.loads(text, object_pairs_hook=_json_object)
    except json.JSONDecodeError as exc:
        raise ArtifactError(f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ArtifactError("manifest root must be an object")

    required = {
        "schema_version",
        "asset_prefix",
        "version",
        "asset_count",
        "checksum_file",
        "assets",
        "rpm",
    }
    if set(data) != required:
        raise ArtifactError("manifest has missing or unknown top-level fields")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ArtifactError("unsupported manifest schema_version")
    if data["asset_prefix"] != ASSET_PREFIX:
        raise ArtifactError(f"asset_prefix must be {ASSET_PREFIX}")

    version = data["version"]
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        raise ArtifactError("manifest version is not canonical semantic version text")
    checksum_file = validate_flat_name(data["checksum_file"], "checksum_file")
    raw_assets = data["assets"]
    if not isinstance(raw_assets, list) or not raw_assets:
        raise ArtifactError("manifest assets must be a non-empty array")
    asset_count = data["asset_count"]
    if type(asset_count) is not int or asset_count != len(raw_assets):
        raise ArtifactError("manifest asset_count does not match assets length")

    rpm = data["rpm"]
    if not isinstance(rpm, dict) or set(rpm) != {"published", "reason"}:
        raise ArtifactError("manifest rpm must contain published and reason")
    if type(rpm["published"]) is not bool or not isinstance(rpm["reason"], str):
        raise ArtifactError("manifest rpm published/reason have invalid types")
    if not rpm["reason"].strip():
        raise ArtifactError("manifest rpm reason must not be empty")

    assets: list[Asset] = []
    names: set[str] = set()
    asset_fields = {"name", "platform", "architecture", "extension", "suffix"}
    for index, raw in enumerate(raw_assets):
        label = f"assets[{index}]"
        if not isinstance(raw, dict) or set(raw) != asset_fields:
            raise ArtifactError(f"{label} has missing or unknown fields")
        if any(not isinstance(raw[field], str) for field in asset_fields):
            raise ArtifactError(f"{label} fields must be strings")
        name = validate_flat_name(raw["name"], f"{label}.name")
        platform = raw["platform"]
        architecture = raw["architecture"]
        extension = raw["extension"]
        suffix = raw["suffix"]
        if platform not in PLATFORM_ARCHITECTURES:
            raise ArtifactError(f"{label}.platform is not supported: {platform}")
        if architecture not in PLATFORM_ARCHITECTURES[platform]:
            raise ArtifactError(f"{label}.architecture does not fit {platform}")
        if not FIELD_NAME.fullmatch(architecture) or not SUFFIX_NAME.fullmatch(suffix):
            raise ArtifactError(f"{label} architecture/suffix is not canonical")
        if not EXTENSION_NAME.fullmatch(extension):
            raise ArtifactError(f"{label}.extension is not canonical")
        if extension not in PLATFORM_EXTENSIONS[platform]:
            raise ArtifactError(f"{label}.extension does not fit {platform}")
        if extension == ".exe":
            if suffix != "-setup":
                raise ArtifactError(f"{label} Windows executable must use -setup suffix")
        elif suffix:
            raise ArtifactError(f"{label} only the Windows executable may have a suffix")
        expected_name = (
            f"{ASSET_PREFIX}_{version}_{architecture}{suffix}{extension}"
        )
        if name != expected_name:
            raise ArtifactError(
                f"{label}.name does not match version/architecture/extension: "
                f"expected {expected_name}, found {name}"
            )
        if name in names:
            raise ArtifactError(f"manifest contains duplicate asset: {name}")
        if name == checksum_file:
            raise ArtifactError("checksum file cannot also be an asset")
        if extension == ".rpm" and not rpm["published"]:
            raise ArtifactError("manifest includes RPM while RPM is not published")
        names.add(name)
        assets.append(
            Asset(
                name=name,
                platform=platform,
                architecture=architecture,
                extension=extension,
                suffix=suffix,
            )
        )

    if rpm["published"] and not any(asset.extension == ".rpm" for asset in assets):
        raise ArtifactError("manifest marks RPM published but contains no RPM asset")
    return Manifest(
        version=version,
        checksum_file=checksum_file,
        assets=tuple(assets),
        rpm_published=rpm["published"],
        rpm_reason=rpm["reason"],
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", help="directory containing release assets")
    parser.add_argument("--manifest", default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--checksum",
        choices=sorted(CHECKSUM_MODES),
        default="required",
        help="checksum file state: absent before hashing, allowed, or required",
    )
    parser.add_argument(
        "--stage",
        dest="stage_directory",
        help="copy the validated set into an absent or empty destination",
    )
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        if args.stage_directory:
            stage_release_directory(
                args.directory,
                args.stage_directory,
                manifest,
                checksum_mode=args.checksum,
            )
            print(
                f"OK staged release assets: {len(manifest.assets)} assets "
                f"into {args.stage_directory}"
            )
        else:
            inspect_directory(
                args.directory, manifest, checksum_mode=args.checksum
            )
            print(
                f"OK release artifact set: {len(manifest.assets)} assets, "
                f"version {manifest.version}"
            )
    except (ArtifactError, OSError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
