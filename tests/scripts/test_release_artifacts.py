from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import verify_checksums
from scripts.check_release_artifacts import (
    ArtifactError,
    inspect_directory,
    load_manifest,
    stage_release_directory,
)

MANIFEST_PATH = str(ROOT / "scripts" / "release_artifacts.json")


def write_release(directory: Path, manifest, *, checksum: bool = True) -> None:
    directory.mkdir()
    for asset in manifest.assets:
        (directory / asset.name).write_bytes(
            f"release-content:{asset.name}".encode("utf-8")
        )
    if checksum:
        lines = []
        for asset in manifest.assets:
            data = (directory / asset.name).read_bytes()
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {asset.name}")
        (directory / manifest.checksum_file).write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )


class ReleaseArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = load_manifest(MANIFEST_PATH)
        self.tempdir = tempfile.TemporaryDirectory(prefix="artifact-tests-")
        self.root = Path(self.tempdir.name)
        self.source = self.root / "source"
        write_release(self.source, self.manifest)
        self.checksum = self.source / self.manifest.checksum_file

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def assert_verify_fails(self, fragment: str) -> None:
        with self.assertRaises(ArtifactError) as caught:
            verify_checksums.verify(str(self.checksum), MANIFEST_PATH)
        self.assertIn(fragment, str(caught.exception))

    def test_exact_regular_asset_set_verifies(self) -> None:
        self.assertEqual(
            verify_checksums.verify(str(self.checksum), MANIFEST_PATH), 6
        )
        entries = inspect_directory(
            str(self.source), self.manifest, checksum_mode="required"
        )
        self.assertEqual(
            set(entries), set(self.manifest.asset_names) | {self.manifest.checksum_file}
        )

    def test_pre_hash_staging_uses_absent_checksum_mode(self) -> None:
        self.checksum.unlink()
        entries = inspect_directory(
            str(self.source), self.manifest, checksum_mode="absent"
        )
        self.assertEqual(set(entries), set(self.manifest.asset_names))
        destination = self.root / "pre-hash-staging"
        stage_release_directory(
            str(self.source),
            str(destination),
            self.manifest,
            checksum_mode="absent",
        )
        self.assertEqual(
            {entry.name for entry in destination.iterdir()},
            set(self.manifest.asset_names),
        )

    def test_missing_asset_is_rejected(self) -> None:
        (self.source / self.manifest.assets[0].name).unlink()
        self.assert_verify_fails("missing asset")

    def test_wrong_named_asset_is_rejected(self) -> None:
        expected = self.manifest.assets[0].name
        wrong = expected.replace("_aarch64", "_arm64")
        (self.source / expected).rename(self.source / wrong)
        with self.assertRaises(ArtifactError) as caught:
            inspect_directory(
                str(self.source), self.manifest, checksum_mode="required"
            )
        message = str(caught.exception)
        self.assertIn(f"missing asset: {expected}", message)
        self.assertIn(f"unexpected asset: {wrong}", message)

    def test_hidden_extra_asset_is_rejected(self) -> None:
        (self.source / ".hidden").write_text("not allowed", encoding="utf-8")
        with self.assertRaises(ArtifactError) as caught:
            inspect_directory(
                str(self.source), self.manifest, checksum_mode="required"
            )
        self.assertIn("unexpected asset: .hidden", str(caught.exception))

    def test_rpm_is_explicitly_not_published(self) -> None:
        self.assertFalse(self.manifest.rpm_published)
        self.assertIn("not published", self.manifest.rpm_reason)
        rpm_name = f"EPHEMORA-TRACE_{self.manifest.version}_amd64.rpm"
        (self.source / rpm_name).write_bytes(b"rpm")
        with self.assertRaises(ArtifactError) as caught:
            inspect_directory(
                str(self.source), self.manifest, checksum_mode="required"
            )
        self.assertIn("RPM is not published by policy", str(caught.exception))

    def test_symlink_asset_is_rejected(self) -> None:
        target = self.root / "outside-target"
        target.write_bytes(b"outside")
        asset = self.source / self.manifest.assets[0].name
        asset.unlink()
        asset.symlink_to(target)
        self.assert_verify_fails("symlink rejected")

    def test_symlink_checksum_file_is_rejected(self) -> None:
        target = self.root / "outside-checksums"
        target.write_bytes(self.checksum.read_bytes())
        self.checksum.unlink()
        self.checksum.symlink_to(target)
        self.assert_verify_fails("symlink rejected")

    def test_non_regular_asset_is_rejected(self) -> None:
        asset = self.source / self.manifest.assets[0].name
        asset.unlink()
        asset.mkdir()
        with self.assertRaises(ArtifactError) as caught:
            inspect_directory(
                str(self.source), self.manifest, checksum_mode="required"
            )
        self.assertIn("non-regular asset rejected", str(caught.exception))

    def test_checksum_mismatch_is_rejected(self) -> None:
        asset = self.source / self.manifest.assets[0].name
        asset.write_bytes(b"changed after checksum generation")
        self.assert_verify_fails("checksum mismatch")

    def test_checksum_path_traversal_and_duplicates_are_rejected(self) -> None:
        original = self.checksum.read_text(encoding="utf-8")
        self.checksum.write_text(
            original + f"{'0' * 64}  ../outside\n", encoding="utf-8"
        )
        self.assert_verify_fails("flat, space-free filename")
        self.checksum.write_text(
            original + original.splitlines()[0] + "\n", encoding="utf-8"
        )
        self.assert_verify_fails("duplicate asset")

    def test_manifest_rejects_inconsistent_version_architecture_and_count(self) -> None:
        original = json.loads(Path(MANIFEST_PATH).read_text(encoding="utf-8"))
        mutations = {
            "version": lambda data: data.__setitem__("version", "0.1.1-beta.2"),
            "architecture": lambda data: data["assets"][0].__setitem__(
                "architecture", "arm64"
            ),
            "extension": lambda data: data["assets"][0].__setitem__(
                "extension", ".pkg"
            ),
            "count": lambda data: data.__setitem__("asset_count", 5),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                data = json.loads(json.dumps(original))
                mutate(data)
                path = self.root / f"invalid-{label}.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaises(ArtifactError):
                    load_manifest(str(path))

    def test_staging_requires_empty_real_destination(self) -> None:
        destination = self.root / "staged"
        stage_release_directory(
            str(self.source),
            str(destination),
            self.manifest,
            checksum_mode="required",
        )
        self.assertEqual(
            {entry.name for entry in destination.iterdir()},
            set(self.manifest.asset_names) | {self.manifest.checksum_file},
        )

        nonempty = self.root / "nonempty"
        nonempty.mkdir()
        (nonempty / "keep").write_text("do not delete", encoding="utf-8")
        with self.assertRaises(ArtifactError) as caught:
            stage_release_directory(
                str(self.source),
                str(nonempty),
                self.manifest,
                checksum_mode="required",
            )
        self.assertIn("must be absent or empty", str(caught.exception))
        self.assertEqual((nonempty / "keep").read_text(encoding="utf-8"), "do not delete")

        real_empty = self.root / "real-empty"
        real_empty.mkdir()
        link = self.root / "staging-link"
        link.symlink_to(real_empty, target_is_directory=True)
        with self.assertRaises(ArtifactError) as caught:
            stage_release_directory(
                str(self.source),
                str(link),
                self.manifest,
                checksum_mode="required",
            )
        self.assertIn("symlink directory rejected", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
