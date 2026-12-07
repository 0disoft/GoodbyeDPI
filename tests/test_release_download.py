from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError

from tools import release


NAME = "fixture.zip"
URL = "https://example.test/fixture.zip"
PAYLOAD = b"verified dependency fixture"
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


class Response(io.BytesIO):
    def __init__(self, payload, length=None):
        super().__init__(payload)
        self.headers = {"Content-Length": str(len(payload) if length is None else length)}


class DependencyTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory())
        self.cache = Path(temporary)
        self.enterContext(patch.dict(release.DEPENDENCIES, {NAME: (URL, DIGEST)}))
        self.sleep = self.enterContext(patch.object(release, "sleep"))

    def test_retries_transient_response_and_truncated_body(self):
        responses = [
            HTTPError(URL, 503, "temporarily unavailable", {}, None),
            Response(PAYLOAD[:5], length=len(PAYLOAD)),
            Response(PAYLOAD),
        ]
        with patch.object(release, "urlopen", side_effect=responses) as open_url:
            archive = release.dependency(self.cache, NAME)
        self.assertEqual(archive.read_bytes(), PAYLOAD)
        self.assertEqual(open_url.call_count, 3)
        self.assertEqual(self.sleep.call_args_list, [call(1), call(2)])
        self.assertEqual(list(self.cache.iterdir()), [archive])

    def test_persistent_timeout_leaves_no_partial_file(self):
        with patch.object(release, "urlopen", side_effect=TimeoutError("network timeout")) as open_url:
            with self.assertRaisesRegex(TimeoutError, "network timeout"):
                release.dependency(self.cache, NAME)
        self.assertEqual(open_url.call_count, 3)
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_checksum_mismatch_is_not_retried_or_cached(self):
        with patch.object(release, "urlopen", return_value=Response(b"wrong file")) as open_url:
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                release.dependency(self.cache, NAME)
        open_url.assert_called_once()
        self.sleep.assert_not_called()
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_parallel_downloads_do_not_share_a_temporary_file(self):
        pending = Barrier(2)
        downloaded = Barrier(2)

        def open_response(request, timeout):
            pending.wait(timeout=5)
            self.assertEqual(len(list(self.cache.glob("*.part"))), 2)
            downloaded.wait(timeout=5)
            return Response(PAYLOAD)

        with patch.object(release, "urlopen", side_effect=open_response):
            with ThreadPoolExecutor(max_workers=2) as executor:
                tasks = [executor.submit(release.dependency, self.cache, NAME) for _ in range(2)]
                archives = [task.result(timeout=10) for task in tasks]
        self.assertEqual(archives[0], archives[1])
        self.assertEqual(archives[0].read_bytes(), PAYLOAD)
        self.assertEqual(list(self.cache.iterdir()), [archives[0]])


if __name__ == "__main__":
    unittest.main()
