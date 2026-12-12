import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import release


REQUIRED_LIVE_CHECKS = (
    "driver_open_close", "service_start_stop", "managed_upgrade_rollback", "standard_user_status",
    "ipv4_loopback_http", "ipv6_loopback_http", "live_policy_reload",
)


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory())
        self.archive = Path(temporary, "goodbyedpi-v1.9.0-windows-x64.zip")
        release.write_zip(self.archive, {"fixture.txt": b"release payload"})
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.args = self.archive, "x64", "v1.9.0", "a" * 40, "v1.8.0"
        self.identity = {
            "schema_version": 1, "version": "v1.9.0", "architecture": "x64",
            "source_commit": "a" * 40, "archive": self.archive.name, "sha256": digest,
        }
        self.report = {
            **self.identity,
            "previous": {"version": "v1.8.0", "archive": "goodbyedpi-v1.8.0-windows-x64.zip", "sha256": "b" * 64},
            "windows": {"version": "10.0.20348", "build": "20348", "revision": 1, "architecture": "x64"},
            "checks": sorted(REQUIRED_LIVE_CHECKS),
        }
        self.archive.with_suffix(".zip.sha256").write_text(f"{digest}  {self.archive.name}\n", encoding="ascii")
        self.archive.with_suffix(".build.json").write_text(json.dumps(self.identity), encoding="ascii")
        self.evidence = self.archive.with_suffix(".verification.json")
        self.evidence.write_text(json.dumps(self.report), encoding="ascii")

    def test_accepts_matching_zip_and_report(self):
        release.verify_evidence(*self.args)

    def test_extended_report_is_mandatory_from_2_8(self):
        name = "goodbyedpi-v2.8.0-windows-x64.zip"
        archive = self.archive.with_name(name)
        archive.write_bytes(self.archive.read_bytes())
        identity = {**self.identity, "version": "v2.8.0", "archive": name}
        archive.with_suffix(".build.json").write_text(json.dumps(identity), encoding="ascii")
        archive.with_suffix(".zip.sha256").write_text(f"{identity['sha256']}  {name}", encoding="ascii")
        args = archive, "x64", "v2.8.0", "a" * 40, "v1.8.0"
        path = archive.with_suffix(".verification.json")
        checks = list(REQUIRED_LIVE_CHECKS) + [
            "temporary_policy", "trial_extension", "history_restore_prune", "policy_comparison",
            "network_binding", "settings_transfer", "reviewed_update", "installation_repair",
        ]
        report = {**self.report, **identity, "schema_version": 2, "checks": checks}
        path.write_text(json.dumps(report), encoding="ascii")
        release.verify_evidence(*args)
        for invalid in [checks[:-1], checks + checks[:1], checks[7:], [None], list(REQUIRED_LIVE_CHECKS)]:
            path.write_text(json.dumps({**report, "checks": invalid}), encoding="ascii")
            with self.assertRaisesRegex(ValueError, "Required live checks"):
                release.verify_evidence(*args)
        path.write_text(json.dumps({**report, "schema_version": 1}), encoding="ascii")
        with self.assertRaisesRegex(ValueError, "does not identify"):
            release.verify_evidence(*args)

    def test_optional_checks_never_replace_required_checks(self):
        report = {**self.report, "optional_checks": ["future_check"]}
        self.evidence.write_text(json.dumps(report), encoding="ascii")
        release.verify_evidence(*self.args)
        for items in (["a", "a"], [None], "future_check", [report["checks"][0]]):
            self.evidence.write_text(json.dumps({**report, "optional_checks": items}), encoding="ascii")
            with self.assertRaises(ValueError):
                release.verify_evidence(*self.args)

    def test_provenance_binds_repository_workflow_tag_and_commit(self):
        with patch.object(release.subprocess, "run") as run:
            release.verify_origin(self.archive, "v1.9.0", "a" * 40, "release")
            args = run.call_args.args[0]
            for flag, value in (("--source-ref", "refs/tags/v1.9.0"), ("--source-digest", "a" * 40),
                                ("--repo", "0disoft/GoodbyeDPI"),
                                ("--signer-workflow", "0disoft/GoodbyeDPI/.github/workflows/release.yml")):
                self.assertEqual(args[args.index(flag) + 1], value)
            self.assertIn("--deny-self-hosted-runners", args)
            self.assertTrue(run.call_args.kwargs["check"])
            with self.assertRaises(ValueError):
                release.verify_origin(self.archive, "v2.13.0", "a" * 40, "release")
            run.assert_called_once()

    def test_rejects_repacked_zip_with_new_checksum(self):
        release.write_zip(self.archive, {"fixture.txt": b"different release payload"})
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.archive.with_suffix(".zip.sha256").write_text(f"{digest}  {self.archive.name}\n", encoding="ascii")
        self.archive.with_suffix(".build.json").write_text(
            json.dumps({**self.identity, "sha256": digest}), encoding="ascii",
        )
        with self.assertRaisesRegex(ValueError, "Live verification does not identify"):
            release.verify_evidence(*self.args)

    def test_rejects_mismatched_live_results(self):
        for key, value, error in (
            ("source_commit", "c" * 40, "does not identify"),
            ("architecture", "x86", "does not identify"),
            ("previous", {**self.report["previous"], "version": "v1.7.0"}, "unexpected baseline"),
            ("windows", {**self.report["windows"], "architecture": "x86"}, "Windows environment"),
        ):
            with self.subTest(key=key):
                changed = {**self.report, key: value}
                self.evidence.write_text(json.dumps(changed), encoding="ascii")
                with self.assertRaisesRegex(ValueError, error):
                    release.verify_evidence(*self.args)

    def test_rejects_each_missing_live_check(self):
        for check in REQUIRED_LIVE_CHECKS:
            with self.subTest(check=check):
                changed = {**self.report, "checks": [name for name in self.report["checks"] if name != check]}
                self.evidence.write_text(json.dumps(changed), encoding="ascii")
                with self.assertRaisesRegex(ValueError, "Required live checks"):
                    release.verify_evidence(*self.args)
