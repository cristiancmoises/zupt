#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare original Qt 6.8.3 notice files from pinned source archives."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import stat
import sys
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath

VERSION = "6.8.3"
MODULES = ("qtbase", "qtdeclarative", "qtsvg", "qttools", "qttranslations")
SOURCE_BASE = f"https://download.qt.io/archive/qt/6.8/{VERSION}/submodules"
MAX_NOTICE_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class ArchivePin:
    filename: str
    size: int
    sha256: str
    url: str


ARCHIVES = {
    "qtbase": ArchivePin(
        "qtbase-everywhere-src-6.8.3.zip",
        74010483,
        "992bf7766e214a341ef793eb3665fb784787d2fd666955f5f507f4c6f1f770dd",
        f"{SOURCE_BASE}/qtbase-everywhere-src-6.8.3.zip",
    ),
    "qtdeclarative": ArchivePin(
        "qtdeclarative-everywhere-src-6.8.3.zip",
        83650162,
        "3ba85e9807958bd61606ce72af189be312396030b9946ca79d9e38347306d88e",
        f"{SOURCE_BASE}/qtdeclarative-everywhere-src-6.8.3.zip",
    ),
    "qtsvg": ArchivePin(
        "qtsvg-everywhere-src-6.8.3.zip",
        2651981,
        "90643c1ba05245abedc2bcd9d4f745568dc27a1b37dd3ba861fd19d8ac6a7c46",
        f"{SOURCE_BASE}/qtsvg-everywhere-src-6.8.3.zip",
    ),
    "qttools": ArchivePin(
        "qttools-everywhere-src-6.8.3.zip",
        15503208,
        "4797251aa4d04c9d9da279d8da75f6348f76cff2a75192eac7cca81f5e1b1b38",
        f"{SOURCE_BASE}/qttools-everywhere-src-6.8.3.zip",
    ),
    "qttranslations": ArchivePin(
        "qttranslations-everywhere-src-6.8.3.zip",
        3159682,
        "2a51d6d2a143b17fb0f9a0ac5fbab67602a950447504ec8cb8e23db12ccd3beb",
        f"{SOURCE_BASE}/qttranslations-everywhere-src-6.8.3.zip",
    ),
}


class NoticeError(RuntimeError):
    """An input archive or output destination did not meet the notice contract."""


@dataclass(frozen=True)
class Member:
    info: zipfile.ZipInfo
    relative_path: str
    is_directory: bool


def _validate_zip_name(name: str, root: str) -> tuple[str, bool]:
    is_directory = name.endswith("/")
    raw = name[:-1] if is_directory else name
    if not raw or "\\" in raw or "\0" in raw or raw.startswith("/"):
        raise NoticeError(f"unsafe ZIP member name: {name!r}")
    if any(ord(character) < 32 or ord(character) == 127 for character in raw):
        raise NoticeError(f"control character in ZIP member name: {name!r}")
    pieces = raw.split("/")
    if any(piece in ("", ".", "..") or ":" in piece for piece in pieces):
        raise NoticeError(f"unsafe ZIP member path: {name!r}")
    if pieces[0] != root:
        raise NoticeError(f"unexpected ZIP root in member: {name!r}")
    if len(pieces) == 1:
        if not is_directory:
            raise NoticeError(f"archive root is not a directory: {name!r}")
        return "", True
    return "/".join(pieces[1:]), is_directory


def _index_archive(module: str, archive: zipfile.ZipFile) -> dict[str, Member]:
    root = f"{module}-everywhere-src-{VERSION}"
    members: dict[str, Member] = {}
    folded: dict[str, str] = {}
    root_seen = False
    for info in archive.infolist():
        relative, is_directory = _validate_zip_name(info.filename, root)
        mode = info.external_attr >> 16
        file_type = stat.S_IFMT(mode)
        if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise NoticeError(f"non-regular ZIP member: {info.filename!r}")
        if bool(file_type == stat.S_IFDIR) != is_directory and file_type != 0:
            raise NoticeError(
                f"ZIP member type disagrees with its name: {info.filename!r}"
            )
        if info.flag_bits & 0x1:
            raise NoticeError(
                f"encrypted ZIP member is not supported: {info.filename!r}"
            )
        if not relative:
            if root_seen:
                raise NoticeError(f"duplicate ZIP root entry: {info.filename!r}")
            root_seen = True
            continue
        previous = folded.get(relative.casefold())
        if previous is not None:
            raise NoticeError(
                f"duplicate or case-colliding ZIP paths: {previous!r}, {relative!r}"
            )
        folded[relative.casefold()] = relative
        members[relative] = Member(info, relative, is_directory)

    for member in members.values():
        if member.is_directory:
            continue
        for parent in PurePosixPath(member.relative_path).parents:
            parent_name = parent.as_posix()
            if (
                parent_name != "."
                and parent_name in members
                and not members[parent_name].is_directory
            ):
                raise NoticeError(
                    f"ZIP file blocks a parent directory: {parent_name!r}"
                )
    return members


def _read_member(archive: zipfile.ZipFile, member: Member) -> bytes:
    if member.info.file_size > MAX_NOTICE_BYTES:
        raise NoticeError(f"notice member is too large: {member.info.filename!r}")
    try:
        with archive.open(member.info, "r") as source:
            data = source.read(MAX_NOTICE_BYTES + 1)
    except (
        OSError,
        EOFError,
        RuntimeError,
        NotImplementedError,
        zipfile.BadZipFile,
    ) as error:
        raise NoticeError(
            f"cannot read ZIP member {member.info.filename!r}: {error}"
        ) from error
    if len(data) != member.info.file_size or len(data) > MAX_NOTICE_BYTES:
        raise NoticeError(
            f"ZIP member size does not match its data: {member.info.filename!r}"
        )
    return data


def _decode_attribution(data: bytes, member_name: str) -> list[dict[str, object]]:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result and key in (
                "LicenseFile",
                "LicenseFiles",
                "CopyrightFile",
            ):
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        document = json.loads(
            data.decode("utf-8"), strict=False, object_pairs_hook=unique_object
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise NoticeError(
            f"invalid Qt attribution JSON {member_name}: {error}"
        ) from error
    if isinstance(document, dict):
        records = [document]
    elif isinstance(document, list) and all(
        isinstance(record, dict) for record in document
    ):
        records = document
    else:
        raise NoticeError(f"unsupported Qt attribution JSON shape: {member_name}")
    return records


def _referenced_members(
    module: str,
    attribution: str,
    records: list[dict[str, object]],
    members: dict[str, Member],
) -> list[dict[str, str]]:
    references = []
    for record in records:
        for field in ("LicenseFile", "LicenseFiles", "CopyrightFile"):
            if field not in record:
                continue
            value = record[field]
            if isinstance(value, str):
                values = [value]
            elif isinstance(value, list) and all(
                isinstance(item, str) for item in value
            ):
                values = value
            else:
                raise NoticeError(f"invalid {field} value in {attribution}")
            for reference in values:
                if not reference:
                    continue
                if "\\" in reference or "\0" in reference or reference.startswith("/"):
                    raise NoticeError(
                        f"unsafe {field} path in {attribution}: {reference!r}"
                    )
                if any(
                    ord(character) < 32 or ord(character) == 127
                    for character in reference
                ):
                    raise NoticeError(
                        f"control character in {field} path in {attribution}"
                    )
                target = posixpath.normpath(
                    posixpath.join(posixpath.dirname(attribution), reference)
                )
                if target in (".", "..") or target.startswith("../") or ":" in target:
                    raise NoticeError(
                        f"{field} path escapes {module} source root: {reference!r}"
                    )
                member = members.get(target)
                if member is None or member.is_directory:
                    raise NoticeError(
                        f"referenced {field} file is missing: {attribution}: {reference}"
                    )
                references.append(
                    {
                        "module": module,
                        "attributionMember": attribution,
                        "field": field,
                        "reference": reference,
                        "resolvedMember": target,
                    }
                )
    return references


def _is_module_root_legal_file(relative: str) -> bool:
    if "/" in relative:
        return False
    return relative.casefold().startswith(
        ("license", "licence", "copying", "copyright")
    )


def _load_notice_payloads(
    module: str, archive: zipfile.ZipFile
) -> tuple[dict[str, bytes], list[dict[str, str]]]:
    members = _index_archive(module, archive)
    selected = set()
    references = []
    for relative, member in members.items():
        if member.is_directory:
            continue
        parts = relative.split("/")
        if parts[-1].casefold() == "qt_attribution.json":
            selected.add(relative)
        if any(part.casefold() == "licenses" for part in parts):
            selected.add(relative)
        if _is_module_root_legal_file(relative):
            selected.add(relative)

    payloads = {}
    for attribution in sorted(
        path for path in selected if path.casefold().endswith("qt_attribution.json")
    ):
        data = _read_member(archive, members[attribution])
        payloads[attribution] = data
        records = _decode_attribution(data, attribution)
        for reference in _referenced_members(module, attribution, records, members):
            selected.add(reference["resolvedMember"])
            references.append(reference)

    if sum(members[path].info.file_size for path in selected) > MAX_NOTICE_BYTES:
        raise NoticeError(
            f"selected notice materials exceed {MAX_NOTICE_BYTES} bytes in {module}"
        )
    for relative in sorted(selected):
        if relative not in payloads:
            payloads[relative] = _read_member(archive, members[relative])
    return payloads, references


def _write_new_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except OSError as error:
        raise NoticeError(
            f"cannot write staged notice file {path.name}: {error}"
        ) from error


def _notice_index(pins: dict[str, ArchivePin]) -> bytes:
    lines = [
        "Qt 6.8.3 source notice materials",
        "",
        "This tree preserves original Qt attribution records and legal text files from the source archives below.",
        "The installed component inventory/SBOM identifies which runtime components are included in a product.",
        "See MANIFEST.txt for the verified archive and copied-file hashes.",
        "",
        "Source archives:",
    ]
    lines.extend(f"- {module}: {pins[module].url}" for module in MODULES)
    lines.extend(
        (
            "",
            "Original attribution and legal text bytes are preserved under qt-licenses/.",
            "",
        )
    )
    return "\n".join(lines).encode("utf-8")


def _manifest(
    pins: dict[str, ArchivePin],
    payloads: dict[str, dict[str, bytes]],
    references: list[dict[str, str]],
) -> bytes:
    files = []
    for module in MODULES:
        for relative, data in sorted(payloads[module].items()):
            files.append(
                {
                    "module": module,
                    "archiveMember": f"{module}-everywhere-src-{VERSION}/{relative}",
                    "outputPath": f"qt-licenses/{module}/{relative}",
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
    document = {
        "format": "qt-runtime-notice-manifest-v1",
        "qtVersion": VERSION,
        "archives": [
            {
                "module": module,
                "filename": pins[module].filename,
                "url": pins[module].url,
                "size": pins[module].size,
                "sha256": pins[module].sha256,
            }
            for module in MODULES
        ],
        "licenseReferences": sorted(
            references,
            key=lambda item: (
                item["module"],
                item["attributionMember"],
                item["field"],
                item["reference"],
                item["resolvedMember"],
            ),
        ),
        "files": files,
    }
    return (
        json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    ).encode("utf-8")


def _read_pinned_archive(path: Path, pin: ArchivePin) -> bytes:
    try:
        with path.open("rb") as source:
            data = source.read(pin.size + 1)
    except OSError as error:
        raise NoticeError(
            f"cannot read pinned archive {pin.filename}: {error}"
        ) from error
    if len(data) != pin.size:
        raise NoticeError(f"pinned archive has the wrong byte count: {pin.filename}")
    if hashlib.sha256(data).hexdigest() != pin.sha256:
        raise NoticeError(f"pinned archive hash mismatch: {pin.filename}")
    return data


def prepare(archives_dir: Path, output_dir: Path, *, pins=None) -> None:
    pins = ARCHIVES if pins is None else pins
    if set(pins) != set(MODULES):
        raise NoticeError(
            "the pin set must contain exactly the five supported Qt modules"
        )

    archive_root = Path(archives_dir)
    output = Path(output_dir)
    if not archive_root.is_dir():
        raise NoticeError(f"archive input is not a directory: {archive_root}")
    if not output.name or output.name in (".", ".."):
        raise NoticeError("output must name a new directory")
    output_parent = output.parent.resolve()
    if not output_parent.is_dir():
        raise NoticeError(f"output parent is not a directory: {output_parent}")
    output = output_parent / output.name
    if os.path.lexists(output):
        raise NoticeError(f"output already exists: {output}")

    payloads = {}
    references = []
    for module in MODULES:
        pin = pins[module]
        expected_filename = f"{module}-everywhere-src-{VERSION}.zip"
        if pin.filename != expected_filename:
            raise NoticeError(f"unexpected pinned archive name for {module}")
        archive_bytes = _read_pinned_archive(archive_root / pin.filename, pin)
        try:
            with zipfile.ZipFile(BytesIO(archive_bytes), "r") as archive:
                payloads[module], module_references = _load_notice_payloads(
                    module, archive
                )
        except (OSError, EOFError, zipfile.BadZipFile) as error:
            raise NoticeError(f"invalid ZIP archive for {module}: {error}") from error
        references.extend(module_references)
        del archive_bytes

    try:
        output.mkdir(mode=0o700)
    except FileExistsError as error:
        raise NoticeError(f"output already exists: {output}") from error
    except OSError as error:
        raise NoticeError(
            f"cannot create output directory {output}: {error}"
        ) from error

    for module in MODULES:
        for relative, data in sorted(payloads[module].items()):
            destination = (
                output / "qt-licenses" / module / Path(*PurePosixPath(relative).parts)
            )
            _write_new_file(destination, data)
    _write_new_file(output / "QT-NOTICE.txt", _notice_index(pins))
    _write_new_file(output / "MANIFEST.txt", _manifest(pins, payloads, references))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archives",
        required=True,
        type=Path,
        help="directory containing the five pinned ZIP files",
    )
    parser.add_argument(
        "--output", required=True, type=Path, help="new output directory to create"
    )
    args = parser.parse_args(argv)
    try:
        prepare(args.archives, args.output)
    except NoticeError as error:
        print(f"prepare-qt-runtime-notices: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
