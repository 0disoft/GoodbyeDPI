"""Prepare, package and verify a portable GoodbyeDPI release."""

import argparse
import hashlib
from http.client import IncompleteRead
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory, mkdtemp
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
WINDIVERT = "WinDivert-2.2.0-D"
DRIVER_LICENSE = f"{WINDIVERT}/LICENSE"
DEPENDENCIES = {
    f"{WINDIVERT}.zip": (
        f"https://reqrypt.org/download/{WINDIVERT}.zip",
        "1d461cfdfa7ba88ebcfbb3603b71b703e9f72aba8aeff99a75ce293e6f89d2ba",
    ),
    "WinDivert-2.2.0-source.tar.gz": (
        "https://codeload.github.com/basil00/WinDivert/tar.gz/refs/tags/v2.2.0",
        "30d69b17194021c86de221722d8af5ed356bdedf2bb197cd392b0a0ca61b116d",
    ),
}
MACHINES = {"x86": 0x14C, "x64": 0x8664}
DRIVERS = ("WinDivert32.sys", "WinDivert64.sys")
CHECK_SPEC = ROOT / "packaging" / "release-checks.json"


def release_checks(version):
    target = tuple(map(int, version[1:].split(".")))
    required = set()
    schema = None
    for rule in json.loads(CHECK_SPEC.read_text(encoding="ascii")):
        if target < tuple(map(int, rule["since"].split("."))):
            break
        schema = rule["schema"]
        required.update(rule["required"])
    return schema, required


def retryable_download_error(error):
    if isinstance(error, HTTPError):
        return error.code in (408, 500, 502, 503, 504)
    if isinstance(error, URLError):
        error = error.reason
    return (
        isinstance(error, (ConnectionError, TimeoutError, IncompleteRead))
        or isinstance(error, socket.gaierror) and error.errno == socket.EAI_AGAIN
    )


def download_dependency(url, destination):
    request = Request(url, headers={"User-Agent": "GoodbyeDPI-package-tool"})
    attempts = 3
    for attempt in range(attempts):
        try:
            with urlopen(request, timeout=30) as remote, destination.open("wb") as output:
                shutil.copyfileobj(remote, output)
                length = remote.headers.get("Content-Length", "")
                if length.isdecimal() and output.tell() < int(length):
                    raise IncompleteRead(b"", int(length) - output.tell())
            return
        except (OSError, IncompleteRead) as error:
            if isinstance(error, HTTPError):
                error.close()
            if attempt == attempts - 1 or not retryable_download_error(error):
                raise
            sleep(2 ** attempt)


def dependency(cache, name):
    url, expected = DEPENDENCIES[name]
    archive = cache / name
    if not archive.exists():
        with NamedTemporaryFile(dir=cache, prefix=f"{name}.", suffix=".part", delete=False) as file:
            temporary = Path(file.name)
        try:
            download_dependency(url, temporary)
            with temporary.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise ValueError(f"{name} checksum mismatch")
            if not archive.exists():
                try:
                    temporary.rename(archive)
                except (FileExistsError, PermissionError):
                    # Another process may have published and opened the verified path on Windows.
                    if not archive.is_file():
                        raise
        finally:
            temporary.unlink(missing_ok=True)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(f"{name} checksum mismatch. Replace the cached file.")
    return archive


def prepare(cache):
    cache.mkdir(parents=True, exist_ok=True)
    binary = dependency(cache, f"{WINDIVERT}.zip")
    dependency(cache, "WinDivert-2.2.0-source.tar.gz")
    with ZipFile(binary) as vendor:
        members = ["include/windivert.h", "LICENSE"]
        for arch in MACHINES:
            members.extend((f"{arch}/WinDivert.dll", f"{arch}/WinDivert.lib"))
        for member in members:
            path = f"{WINDIVERT}/{member}"
            target = cache / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(vendor.read(path))


def pe_machine(content):
    if content[:2] != b"MZ" or len(content) < 64:
        raise ValueError("Expected a Windows executable")
    offset = struct.unpack_from("<I", content, 60)[0]
    if content[offset:offset + 4] != b"PE\0\0":
        raise ValueError("Expected a PE header")
    return struct.unpack_from("<H", content, offset + 4)[0]


def write_zip(destination, files):
    with ZipFile(destination, "w") as archive:
        for name, content in sorted(files.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            entry.compress_type = ZIP_DEFLATED
            archive.writestr(entry, content, compresslevel=9)


def bundled_manager():
    """Inline the same private scripts loaded by the source entry point before signing."""
    root = ROOT / "packaging"
    source = (root / "manage.ps1").read_text(encoding="utf-8")
    includes = re.compile(r'(?m)^\. "\$PSScriptRoot\\management\\([A-Za-z]+\.ps1)"$')
    names = includes.findall(source)
    if not names or sorted(names) != sorted(p.name for p in (root / "management").glob("*.ps1")):
        raise ValueError("Missing or duplicate management script include")
    script = includes.sub(lambda m: (root / "management" / m[1]).read_text(encoding="utf-8"), source)
    marker = r'Get-Content -LiteralPath "$PSScriptRoot\..\release-checks.json" -Raw'
    if script.count(marker) != 1:
        raise ValueError("Missing release check specification")
    embedded = json.dumps(json.loads(CHECK_SPEC.read_text(encoding="ascii")), separators=(",", ":"))
    script = script.replace(marker, "'" + embedded.replace("'", "''") + "'")
    return script.replace("\n", "\r\n").encode("utf-8")


def package(cache, executable, arch, output, source_commit, management_script=None, manifest_seal=None):
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("Expected a full Git commit SHA")
    expected = MACHINES[arch]
    compiled = executable.read_bytes()
    if pe_machine(compiled) != expected:
        raise ValueError(f"{executable} does not match {arch}")
    control = executable.with_name("goodbyedpi-control.exe")
    controller = control.read_bytes()
    if pe_machine(controller) != expected:
        raise ValueError(f"{control} does not match {arch}")

    binary = dependency(cache, f"{WINDIVERT}.zip")
    source = dependency(cache, "WinDivert-2.2.0-source.tar.gz")
    with ZipFile(binary) as vendor:
        folder = f"{WINDIVERT}/{arch}"
        library = vendor.read(f"{folder}/WinDivert.dll")
        if pe_machine(library) != expected:
            raise ValueError(f"WinDivert.dll does not match {arch}")
        drivers = {
            name: vendor.read(f"{folder}/{name}")
            for name in DRIVERS if f"{folder}/{name}" in vendor.namelist()
        }
        required = {"WinDivert64.sys"} if arch == "x64" else set(DRIVERS)
        if set(drivers) != required:
            raise ValueError(f"Unexpected WinDivert driver files for {arch}: {list(drivers)}")
        for driver, content in drivers.items():
            expected = MACHINES["x86" if driver == "WinDivert32.sys" else "x64"]
            if pe_machine(content) != expected:
                raise ValueError(f"Incorrect architecture for {driver}")

        files = {
            "goodbyedpi.exe": compiled,
            control.name: controller,
            "manage.ps1": management_script.read_bytes() if management_script else bundled_manager(),
            "WinDivert.dll": library,
            **drivers,
            "start.cmd": (ROOT / "packaging/start.cmd").read_text().replace("\n", "\r\n").encode("ascii"),
            "README.md": (ROOT / "README.md").read_bytes(),
            "LICENSE": (ROOT / "LICENSE").read_bytes(),
            "THIRD_PARTY_NOTICES.txt": (ROOT / "packaging/THIRD_PARTY_NOTICES.txt").read_bytes(),
            "WinDivert-LICENSE.txt": vendor.read(DRIVER_LICENSE),
            source.name: source.read_bytes(),
        }

    version = re.search(r'^#define GOODBYEDPI_VERSION "(v[0-9]+\.[0-9]+\.[0-9]+)"$',
                        (ROOT / "src/version.h").read_text(), re.M)
    if not version:
        raise ValueError("Cannot identify the release version")
    manifest = {
        "schema_version": 1,
        "version": version[1],
        "source_commit": source_commit,
        "architecture": arch,
        "files": {name: hashlib.sha256(content).hexdigest() for name, content in sorted(files.items())},
    }
    manifest_data = (json.dumps(manifest, indent=2) + "\n").encode("ascii")
    files["package-manifest.json"] = manifest_data
    if manifest_seal:
        signed_seal = manifest_seal.read_bytes()
        expected_header = f"# SHA256: {hashlib.sha256(manifest_data).hexdigest()}".encode("ascii")
        if signed_seal.partition(b"\n")[0].rstrip(b"\r") != expected_header:
            raise ValueError("The signed package integrity file does not match the manifest")
        files["package-integrity.psd1"] = signed_seal
    output.mkdir(parents=True, exist_ok=True)
    destination = output / f"goodbyedpi-{version[1]}-windows-{arch}.zip"
    with TemporaryDirectory(dir=output, prefix=".package-") as folder:
        staged = Path(folder) / destination.name
        write_package_files(staged, files, version[1], arch, source_commit)
        publish_package(staged, output)
    print(f"Verified {destination} ({len(files)} files).")


def write_package_files(destination: Path, files: dict[str, bytes], version: str, arch: str, source_commit: str) -> None:
    write_zip(destination, files)
    with ZipFile(destination) as bundle:
        if set(bundle.namelist()) != files.keys() or bundle.testzip() is not None:
            raise ValueError("Package verification failed")

    with destination.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    destination.with_name(destination.name + ".sha256").write_text(
        f"{digest}  {destination.name}\n", encoding="ascii", newline="\n"
    )
    metadata = {
        "schema_version": 1,
        "version": version,
        "source_commit": source_commit,
        "architecture": arch,
        "archive": destination.name,
        "sha256": digest,
    }
    destination.with_suffix(".build.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="ascii", newline="\n"
    )


def publish_package(staged: Path, output: Path) -> None:
    # Publish the ZIP last. Preserve prior files until every replacement succeeds.
    parts = (staged.with_suffix(".zip.sha256"), staged.with_suffix(".build.json"), staged)
    backup = Path(mkdtemp(dir=output, prefix=".previous-"))
    replaced: list[Path] = []
    retain = False
    try:
        for part in parts:
            target = output / part.name
            if target.exists():
                shutil.copy2(target, backup / part.name)
        try:
            for part in parts:
                target = output / part.name
                part.replace(target)
                replaced.append(target)
        except BaseException as failure:
            errors = []
            for target in reversed(replaced):
                prior = backup / target.name
                try:
                    if prior.exists():
                        prior.replace(target)
                    else:
                        target.unlink(missing_ok=True)
                except OSError as error:
                    errors.append(str(error))
            if errors:
                retain = True
                raise OSError(f"Package rollback incomplete. Previous files in {backup}: {errors}") from failure
            raise
    finally:
        if not retain:
            shutil.rmtree(backup)


def verify_evidence(archive, arch, version, source_commit, previous):
    for tag in (version, previous):
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
            raise ValueError(f"Invalid release version: {tag}")
    if tuple(map(int, previous[1:].split("."))) >= tuple(map(int, version[1:].split("."))):
        raise ValueError("Expected an earlier baseline release")
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit) or archive.name != f"goodbyedpi-{version}-windows-{arch}.zip":
        raise ValueError("Unexpected candidate archive or source commit")
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    checksum = archive.with_suffix(".zip.sha256").read_text(encoding="ascii").rstrip("\r\n")
    identity = {
        "schema_version": 1, "archive": archive.name, "sha256": digest,
        "version": version, "architecture": arch, "source_commit": source_commit,
    }
    metadata = json.loads(archive.with_suffix(".build.json").read_text(encoding="ascii"))
    if checksum != f"{digest}  {archive.name}" or metadata != identity:
        raise ValueError(f"Build metadata or checksum does not identify {archive.name}")
    report = json.loads(archive.with_suffix(".verification.json").read_text(encoding="ascii"))
    identity["schema_version"], required = release_checks(version)
    if any(report.get(key) != value for key, value in identity.items()):
        raise ValueError(f"Live verification does not identify {archive.name}")
    prior = report.get("previous", {})
    if (prior.get("version") != previous or prior.get("archive") != f"goodbyedpi-{previous}-windows-{arch}.zip"
            or not re.fullmatch(r"[0-9a-f]{64}", prior.get("sha256", ""))):
        raise ValueError(f"Live verification used an unexpected baseline for {archive.name}")
    windows = report.get("windows", {})
    build = windows.get("build", "")
    revision = windows.get("revision")
    if (not re.fullmatch(r"[0-9]+", build) or not re.fullmatch(rf"[0-9]+\.[0-9]+\.{build}", windows.get("version", ""))
            or type(revision) is not int or revision < 0 or windows.get("architecture") not in ("x86", "x64", "arm64")
            or (arch == "x64" and windows["architecture"] == "x86")):
        raise ValueError(f"Live verification did not identify the Windows environment for {archive.name}")
    checks = report.get("checks", [])
    optional = report.get("optional_checks", [])
    if (not isinstance(checks, list) or not isinstance(optional, list)
            or not all(isinstance(item, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item) for item in checks + optional)
            or set(checks) != required or len(set(checks + optional)) != len(checks + optional)):
        raise ValueError(f"Required live checks are missing or invalid for {archive.name}")
    print(f"Verified live evidence for {archive.name} ({digest}).")


def verify_origin(archive, version, commit, workflow):
    if (not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version) or not re.fullmatch(r"[0-9a-f]{40}", commit)
            or archive.name not in {f"goodbyedpi-{version}-windows-{arch}.zip" for arch in MACHINES}
            or workflow not in ("release", "signed-release")):
        raise ValueError("Expected release archive, tag, commit and workflow")
    repo = "0disoft/GoodbyeDPI"
    subprocess.run(["gh", "attestation", "verify", str(archive.resolve(strict=True)), "--repo", repo,
                    "--signer-workflow", f"{repo}/.github/workflows/{workflow}.yml",
                    "--source-ref", f"refs/tags/{version}", "--source-digest", commit,
                    "--deny-self-hosted-runners"], check=True, timeout=90)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    tasks = parser.add_subparsers(dest="task", required=True)
    prep = tasks.add_parser("prepare")
    prep.add_argument("cache", type=Path)
    build = tasks.add_parser("package")
    build.add_argument("cache", type=Path)
    build.add_argument("executable", type=Path)
    build.add_argument("arch", choices=MACHINES)
    build.add_argument("output", type=Path)
    build.add_argument("--source-commit", help="Full commit SHA, defaults to the checkout's HEAD")
    build.add_argument("--management-script", type=Path, help="Use the management script from the signing stage")
    build.add_argument("--manifest-seal", type=Path, help="Include the Authenticode-signed manifest digest")
    verify = tasks.add_parser("verify-evidence", help="Check that a release ZIP and its live verification agree")
    verify.add_argument("archive", type=Path)
    verify.add_argument("arch", choices=MACHINES)
    verify.add_argument("version")
    verify.add_argument("source_commit")
    verify.add_argument("previous")
    origin = tasks.add_parser("verify-origin", help="Verify a published GitHub build attestation using gh")
    origin.add_argument("archive", type=Path)
    origin.add_argument("version")
    origin.add_argument("source_commit")
    origin.add_argument("--workflow", choices=("release", "signed-release"), default="release")
    args = parser.parse_args()
    if args.task == "prepare":
        prepare(args.cache)
    elif args.task == "verify-origin":
        try:
            verify_origin(args.archive, args.version, args.source_commit, args.workflow)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            parser.error(str(error))
    elif args.task == "verify-evidence":
        try:
            verify_evidence(args.archive, args.arch, args.version, args.source_commit, args.previous)
        except (OSError, ValueError, AttributeError, TypeError) as error:
            parser.error(str(error))
    else:
        commit = args.source_commit
        if commit is None:
            dirty = subprocess.check_output(
                ["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, text=True
            )
            if dirty:
                parser.error("Commit tracked changes before packaging this checkout")
            commit = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
            ).strip()
        package(args.cache, args.executable, args.arch, args.output, commit, args.management_script, args.manifest_seal)


if __name__ == "__main__":
    main()
