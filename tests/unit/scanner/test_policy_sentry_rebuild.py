"""Source integrity and archive safety contracts for the Policy Sentry backport."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from infra.scanners import rebuild_policy_sentry as rebuild


def _archive(*members: tuple[str, bytes, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, payload, kind in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(payload)
            if kind in {tarfile.SYMTYPE, tarfile.LNKTYPE}:
                info.linkname = "../outside"
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


class _Response(io.BytesIO):
    def geturl(self) -> str:
        return rebuild.SOURCE_URL


def test_rebuild_rejects_source_that_does_not_match_published_digest() -> None:
    with patch.object(rebuild.urllib.request, "urlopen", return_value=_Response(b"changed")):
        with pytest.raises(ValueError, match="digest mismatch"):
            rebuild.verified_source()


@pytest.mark.parametrize(
    "name",
    ["../outside", "/outside", "C:/outside", f"{rebuild.SOURCE_ROOT}/../outside", "other/file"],
)
def test_source_archive_rejects_paths_outside_exact_package_root(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="invalid .* archive member"):
        rebuild.extract_source(_archive((name, b"bad", tarfile.REGTYPE)), tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE])
def test_source_archive_rejects_links_and_devices(tmp_path: Path, kind: bytes) -> None:
    member = (f"{rebuild.SOURCE_ROOT}/link", b"", kind)
    with pytest.raises(ValueError, match="invalid .* archive member"):
        rebuild.extract_source(_archive(member), tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_source_archive_rejects_duplicate_paths_before_extracting(tmp_path: Path) -> None:
    member = (f"{rebuild.SOURCE_ROOT}/file", b"value", tarfile.REGTYPE)
    with pytest.raises(ValueError, match="invalid .* archive member"):
        rebuild.extract_source(_archive(member, member), tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_source_archive_enforces_expanded_size_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rebuild, "_MAX_EXPANDED_BYTES", 4)
    member = (f"{rebuild.SOURCE_ROOT}/file", b"large", tarfile.REGTYPE)
    with pytest.raises(ValueError, match="expanded size"):
        rebuild.extract_source(_archive(member), tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_source_archive_preserves_regular_file_bytes(tmp_path: Path) -> None:
    member = (f"{rebuild.SOURCE_ROOT}/nested/file", b"exact\nbytes", tarfile.REGTYPE)
    source = rebuild.extract_source(_archive(member), tmp_path)
    assert (source / "nested/file").read_bytes() == b"exact\nbytes"


def test_source_archive_enforces_member_limit_before_extracting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rebuild, "_MAX_MEMBERS", 1)
    members = [
        (f"{rebuild.SOURCE_ROOT}/first", b"one", tarfile.REGTYPE),
        (f"{rebuild.SOURCE_ROOT}/second", b"two", tarfile.REGTYPE),
    ]
    with pytest.raises(ValueError, match="member count"):
        rebuild.extract_source(_archive(*members), tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_patch_rejects_unexpected_source_without_partial_changes(tmp_path: Path) -> None:
    first = tmp_path / "policy_sentry/shared/iam_data.py"
    first.parent.mkdir(parents=True)
    first.write_text("import orjson\nvalue = orjson.loads(data)\n", encoding="utf-8")
    second = tmp_path / "policy_sentry/util/policy_files.py"
    second.parent.mkdir(parents=True)
    second.write_text("import another_parser\n", encoding="utf-8")
    before = first.read_bytes()
    with pytest.raises(ValueError, match="unexpected .* patch input"):
        rebuild.patch_source(tmp_path)
    assert first.read_bytes() == before


def test_wheel_normalization_is_independent_of_source_order_modes_and_timestamp(
    tmp_path: Path,
) -> None:
    record = f"policy_sentry-{rebuild.LOCAL_VERSION}.dist-info/RECORD"
    members = [("policy_sentry/example.py", b"print('ordinary source')\n"), (record, b"old record")]
    outputs: list[bytes] = []
    for index, ordered in enumerate((members, list(reversed(members)))):
        source = tmp_path / f"original-{index}.whl"
        with zipfile.ZipFile(source, "w") as archive:
            for name, content in ordered:
                info = zipfile.ZipInfo(name, date_time=(2025 + index, 2, 3, 4, 5, 6))
                info.create_system = 0 if index == 0 else 3
                info.external_attr = (0o777 if index == 0 else 0o600) << 16
                archive.writestr(info, content)
        output = tmp_path / f"normalized-{index}.whl"
        rebuild.normalize_wheel(source, output)
        with zipfile.ZipFile(output) as archive:
            assert archive.read(members[0][0]) == members[0][1]
            assert b"sha256=" in archive.read(record)
            assert b"old record" not in archive.read(record)
        outputs.append(output.read_bytes())
    assert outputs[0] == outputs[1]
