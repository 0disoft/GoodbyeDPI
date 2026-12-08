"""Prepare verified WinDivert files and produce a portable GoodbyeDPI ZIP."""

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
from tempfile import NamedTemporaryFile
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
                    temporary.replace(archive)
                except PermissionError:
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
            "manage.ps1": (management_script or ROOT / "packaging/manage.ps1").read_bytes(),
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
        "version": version[1],
        "source_commit": source_commit,
        "architecture": arch,
        "archive": destination.name,
        "sha256": digest,
    }
    destination.with_suffix(".build.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="ascii", newline="\n"
    )
    print(f"Verified {destination} ({len(files)} files).")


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
    args = parser.parse_args()
    if args.task == "prepare":
        prepare(args.cache)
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
