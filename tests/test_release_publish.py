from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import release


class PackagePublicationTests(unittest.TestCase):
    def test_failed_replacement_restores_prior_set_and_permits_retry(self) -> None:
        for existing in (False, True):
            for fail_at in (1, 2, 3):
                with self.subTest(existing=existing, fail_at=fail_at), TemporaryDirectory() as folder:
                    output = Path(folder)
                    stage = output / "stage"
                    stage.mkdir()
                    archive = stage / "build.zip"
                    parts = ("build.zip", "build.zip.sha256", "build.build.json")
                    before = {name: f"previous {name}".encode() for name in parts} if existing else {}
                    candidate = {name: f"new {name}".encode() for name in parts}
                    for name, content in before.items():
                        (output / name).write_bytes(content)
                    for name in parts:
                        (stage / name).write_bytes(candidate[name])
                    replace = Path.replace
                    attempts = 0

                    def fail_once(source: Path, target: Path) -> Path:
                        nonlocal attempts
                        attempts += 1
                        if attempts == fail_at:
                            raise PermissionError("destination locked")
                        return replace(source, target)

                    with patch.object(Path, "replace", fail_once), self.assertRaisesRegex(PermissionError, "locked"):
                        release.publish_package(archive, output)
                    self.assertEqual({p.name: p.read_bytes() for p in output.iterdir() if p != stage}, before)
                    for name in parts:
                        (stage / name).write_bytes(candidate[name])
                    release.publish_package(archive, output)
                    self.assertEqual({p.name: p.read_bytes() for p in output.iterdir() if p != stage},
                                     candidate)

    def test_incomplete_rollback_preserves_original_and_continues_restoring(self) -> None:
        with TemporaryDirectory() as folder:
            output = Path(folder)
            stage = output / "stage"
            stage.mkdir()
            archive = stage / "build.zip"
            checksum = output / "build.zip.sha256"
            metadata = output / "build.build.json"
            original = output / archive.name
            for part in (original, checksum, metadata):
                part.write_bytes(f"old {part.name}".encode())
                (stage / part.name).write_bytes(f"new {part.name}".encode())

            replace = Path.replace

            def fail_publish_and_restore(source: Path, target: Path) -> Path:
                if source == archive:
                    raise PermissionError("ZIP locked")
                if source.parent != stage and target == metadata:
                    raise PermissionError("metadata restore blocked")
                return replace(source, target)

            with patch.object(Path, "replace", fail_publish_and_restore), self.assertRaises(OSError) as failure:
                release.publish_package(archive, output)

            self.assertIsInstance(failure.exception.__cause__, PermissionError)
            self.assertIn("ZIP locked", str(failure.exception.__cause__))
            self.assertIn("metadata restore blocked", str(failure.exception))
            self.assertEqual(original.read_bytes(), b"old build.zip")
            self.assertEqual(checksum.read_bytes(), b"old build.zip.sha256")
            self.assertEqual(metadata.read_bytes(), b"new build.build.json")
            backup, = (p for p in output.iterdir() if p.is_dir() and p != stage)
            self.assertIn(str(backup), str(failure.exception))
            self.assertEqual((backup / metadata.name).read_bytes(), b"old build.build.json")
