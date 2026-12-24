"""Rebuild Policy Sentry with the upstream meteorjson migration backported.

Run in an isolated Python 3.11 environment containing the exact BUILD_TOOLS
versions below. The result is a derived wheel, never an upstream release.
Only the official, digest-pinned source archive is accepted.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import importlib.metadata
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

SOURCE_URL = (
    "https://files.pythonhosted.org/packages/a4/05/"
    "75e8953eb5fa564e45fc5afc61696d38ce779169309ca270224561926fa8/"
    "policy_sentry-0.13.2.tar.gz"
)
SOURCE_SHA256 = "db2b39f92989077f83fc4dd1d064e3ff20b69cfed82168ebdc060e7dce292e77"
MIGRATION_WHEEL_URL = (
    "https://files.pythonhosted.org/packages/35/80/"
    "dde99a91197f3f3bfe82a773799115e333361b01149bf62d3d12fa283700/"
    "policy_sentry-0.17.0-py3-none-any.whl"
)
MIGRATION_WHEEL_SHA256 = "964ff9508035b410e074acfb77e26b3e2130173246bc286e2926dce38d1fc94a"
SOURCE_ROOT = "policy_sentry-0.13.2"
LOCAL_VERSION = "0.13.2+secragraph.1"
WHEEL_NAME = f"policy_sentry-{LOCAL_VERSION}-py3-none-any.whl"
BUILD_TOOLS = {"setuptools": "84.2.1", "wheel": "0.48.0", "packaging": "26.4"}
SOURCE_DATE_EPOCH = "1704067200"  # Fixed archive timestamp: 2024-01-01 UTC.
_ZIP_TIME = (2024, 1, 1, 0, 0, 0)
_MAX_SOURCE_BYTES = 10_000_000
_MAX_EXPANDED_BYTES = 50_000_000
_MAX_MEMBERS = 2_000


def verified_source() -> bytes:
    """Fetch only the fixed upstream source and verify its published digest."""

    with urllib.request.urlopen(SOURCE_URL, timeout=60) as response:  # noqa: S310
        if response.geturl() != SOURCE_URL:
            raise ValueError("unexpected policy-sentry source redirect")
        payload = response.read(_MAX_SOURCE_BYTES + 1)
    if len(payload) > _MAX_SOURCE_BYTES:
        raise ValueError("policy-sentry source exceeds size limit")
    if hashlib.sha256(payload).hexdigest() != SOURCE_SHA256:
        raise ValueError("policy-sentry source digest mismatch")
    return payload


def extract_source(payload: bytes, destination: Path) -> Path:
    """Extract bounded regular files only, with no links or path escapes."""

    root = destination.resolve()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        members: list[tarfile.TarInfo] = []
        seen: set[str] = set()
        expanded = 0
        for member in archive:
            members.append(member)
            if len(members) > _MAX_MEMBERS:
                raise ValueError("invalid policy-sentry archive member count")
            name = member.name.rstrip("/")
            path = PurePosixPath(name)
            if (
                not path.parts
                or path.is_absolute()
                or path.parts[0] != SOURCE_ROOT
                or ".." in path.parts
                or str(path) != name
                or "\\" in name
                or ":" in name
                or not (member.isfile() or member.isdir())
                or name in seen
                or member.size < 0
            ):
                raise ValueError("invalid policy-sentry archive member")
            seen.add(name)
            expanded += member.size
            if expanded > _MAX_EXPANDED_BYTES:
                raise ValueError("policy-sentry archive exceeds expanded size limit")
            target = root.joinpath(*path.parts)
            if not target.resolve().is_relative_to(root):
                raise ValueError("policy-sentry archive path escapes destination")
        if not members:
            raise ValueError("invalid policy-sentry archive member count")
        # Validate the complete member list before creating any extracted files.
        for member in members:
            target = root.joinpath(*PurePosixPath(member.name).parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("policy-sentry archive file is unavailable")
            with stream:
                content = stream.read(member.size + 1)
            if len(content) != member.size:
                raise ValueError("policy-sentry archive file size mismatch")
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                output.write(content)
    return root / SOURCE_ROOT


def patch_source(source: Path) -> None:
    """Backport four upstream parser lines and declare the actual derived build."""

    replacements = {
        "policy_sentry/shared/iam_data.py": (
            ("import orjson\n", "import meteorjson\n"),
            ("orjson.loads(", "meteorjson.loads("),
        ),
        "policy_sentry/util/policy_files.py": (
            ("import orjson\n", "import meteorjson\n"),
            ("orjson.loads(", "meteorjson.loads("),
        ),
        "setup.py": (
            ('    "orjson",\n', '    "meteorjson>=3.13.0,<4",\n'),
            ("([0-9.]+)", "([0-9A-Za-z.+]+)"),
        ),
        "policy_sentry/bin/version.py": (
            ('__version__ = "0.13.2"', f'__version__ = "{LOCAL_VERSION}"'),
        ),
    }
    patched: dict[Path, str] = {}
    for filename, changes in replacements.items():
        path = source / filename
        text = path.read_text(encoding="utf-8")
        for before, after in changes:
            if text.count(before) != 1:
                raise ValueError(f"unexpected policy-sentry patch input: {filename}")
            text = text.replace(before, after)
        patched[path] = text
    for path, text in patched.items():
        path.write_bytes(text.encode("utf-8"))


def validate_wheel(wheel: Path, source: Path) -> None:
    """Require the actual patched sources, dependency metadata and original license."""

    prefix = f"policy_sentry-{LOCAL_VERSION}.dist-info/"
    with zipfile.ZipFile(wheel) as archive:
        metadata = BytesParser().parsebytes(archive.read(prefix + "METADATA"))
        if metadata["Name"].replace("_", "-") != "policy-sentry":
            raise ValueError("unexpected rebuilt package identity")
        if metadata["Version"] != LOCAL_VERSION:
            raise ValueError("unexpected rebuilt package version")
        requirements = metadata.get_all("Requires-Dist", [])
        if any(requirement.lower().startswith("orjson") for requirement in requirements):
            raise ValueError("rebuilt package retains orjson dependency")
        if "meteorjson<4,>=3.13.0" not in requirements:
            raise ValueError("rebuilt package is missing the meteorjson dependency")
        for filename in (
            "policy_sentry/shared/iam_data.py",
            "policy_sentry/util/policy_files.py",
            "policy_sentry/bin/version.py",
        ):
            if archive.read(filename) != (source / filename).read_bytes():
                raise ValueError("rebuilt wheel does not contain the patched source")
        licenses = [name for name in archive.namelist() if name.endswith("/LICENSE")]
        original_license = (source / "LICENSE").read_bytes()
        if not any(archive.read(name) == original_license for name in licenses):
            raise ValueError("rebuilt wheel is missing its original license")
        wheel_metadata = BytesParser().parsebytes(archive.read(prefix + "WHEEL"))
        if wheel_metadata["Root-Is-Purelib"] != "true" or wheel_metadata["Tag"] != "py3-none-any":
            raise ValueError("rebuilt wheel must be platform-independent")


def normalize_wheel(source: Path, destination: Path) -> None:
    """Make archive bytes independent of host file modes, mtimes and compression."""

    with zipfile.ZipFile(source) as archive:
        contents = {name: archive.read(name) for name in archive.namelist()}
        if len(contents) != len(archive.namelist()):
            raise ValueError("duplicate rebuilt wheel member")
    record = f"policy_sentry-{LOCAL_VERSION}.dist-info/RECORD"
    if record not in contents:
        raise ValueError("rebuilt wheel has no RECORD")
    records = io.StringIO(newline="")
    writer = csv.writer(records, lineterminator="\n")
    for name in sorted(contents):
        if name != record:
            data = contents[name]
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
            writer.writerow((name, "sha256=" + digest.decode("ascii"), len(data)))
    writer.writerow((record, "", ""))
    contents[record] = records.getvalue().encode("utf-8")
    with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_STORED) as archive:
        for name, content in sorted(contents.items()):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)


def rebuild(destination: Path) -> Path:
    """Build the derived wheel in a disposable directory and retain provenance."""

    for package, expected in BUILD_TOOLS.items():
        if importlib.metadata.version(package) != expected:
            raise ValueError(f"build requires {package}=={expected}")
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    output = destination / WHEEL_NAME
    if output.exists():
        raise ValueError("rebuilt wheel output already exists")
    with tempfile.TemporaryDirectory(prefix="ps-", dir=destination) as temporary:
        workspace = Path(temporary)
        source = extract_source(verified_source(), workspace)
        patch_source(source)
        build_environment = {
            **os.environ,
            "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH,
            "PYTHONHASHSEED": "0",
            "PYTHONUTF8": "1",
        }
        built = subprocess.run(  # noqa: S603 - fixed command, digest-verified upstream source.
            [sys.executable, "setup.py", "bdist_wheel", "--dist-dir", str(workspace / "wheel")],
            cwd=source,
            env=build_environment,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if built.returncode:
            raise RuntimeError(
                "policy-sentry build failed: " + (built.stdout + built.stderr)[-3000:]
            )
        raw_wheel = workspace / "wheel" / WHEEL_NAME
        validate_wheel(raw_wheel, source)
        normalize_wheel(raw_wheel, output)
        validate_wheel(output, source)
        license_sha256 = hashlib.sha256((source / "LICENSE").read_bytes()).hexdigest()
    provenance = {
        "name": "policy-sentry",
        "version": LOCAL_VERSION,
        "source_url": SOURCE_URL,
        "source_sha256": SOURCE_SHA256,
        "upstream_migration": "https://pypi.org/project/policy-sentry/0.17.0/",
        "upstream_migration_wheel": {
            "url": MIGRATION_WHEEL_URL,
            "sha256": MIGRATION_WHEEL_SHA256,
            "files": [
                "policy_sentry/shared/iam_data.py",
                "policy_sentry/util/policy_files.py",
            ],
        },
        "license": {
            "preserved_from_source": True,
            "path_in_wheel": f"policy_sentry-{LOCAL_VERSION}.dist-info/licenses/LICENSE",
            "sha256": license_sha256,
        },
        "changes": [
            "Backport the two meteorjson imports and two loads calls from upstream 0.17.0.",
            "Declare meteorjson dependency and the derived local version in build metadata.",
        ],
        "build_tools": BUILD_TOOLS,
        "source_date_epoch": SOURCE_DATE_EPOCH,
        "wheel": output.name,
        "wheel_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    }
    with output.with_suffix(".provenance.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(provenance, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(provenance, sort_keys=True))
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_directory", type=Path)
    arguments = parser.parse_args()
    rebuild(arguments.output_directory)


if __name__ == "__main__":
    main()
