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
                    before = {name: b"previous" for name in parts} if existing else {}
                    for name, content in before.items():
                        (output / name).write_bytes(content)
                    for name in parts:
                        (stage / name).write_bytes(b"new")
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
                        (stage / name).write_bytes(b"new")
                    release.publish_package(archive, output)
                    self.assertEqual({p.name: p.read_bytes() for p in output.iterdir() if p != stage},
                                     {name: b"new" for name in parts})
