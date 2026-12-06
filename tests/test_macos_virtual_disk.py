# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise Rust raw-disk backup/restore on two owned macOS raw images.

This is intentionally a standalone runner test, not a general local test. It
requires the executable path as its only argument and refuses to attach images
outside a GitHub-hosted macOS runner.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.parsers.expat import ExpatError

IMAGE_BYTES = 32 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024
ARCHIVE_LIMIT = IMAGE_BYTES + 4 * 1024 * 1024
TIME_LIMIT = 300.0
WHOLE_DEVICE = re.compile(r"/dev/disk([0-9]+)\Z")


class HarnessFailure(RuntimeError):
    """A bounded, path-free diagnostic for the CI test."""


class Deadline:
    def __init__(self) -> None:
        self.end = time.monotonic() + TIME_LIMIT

    def remaining(self, stage: str) -> float:
        left = self.end - time.monotonic()
        if left <= 0:
            raise HarnessFailure(f"300-second test budget expired before {stage}")
        return left


def failure_message(
    stage: str,
    status: int,
    stderr: bytes,
    redactions: tuple[str, ...] = (),
) -> str:
    message = f"{stage} failed with status {status}"
    if not redactions or not stderr:
        return message
    tail = stderr[-4096:].decode("utf-8", errors="replace")
    for path in sorted({value for value in redactions if value}, key=len, reverse=True):
        tail = tail.replace(path, "<path>")
    tail = "".join(
        " " if unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} else char
        for char in tail
    )
    tail = tail.replace("::", ": :").replace("##[", "# [")
    bounded = tail.encode("utf-8")[-4096:].decode("utf-8", errors="ignore")
    return f"{message}; stderr tail: {bounded}"


def run(
    argv: list[str],
    deadline: Deadline,
    stage: str,
    diagnostic_redactions: tuple[str, ...] = (),
) -> bytes:
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=deadline.remaining(stage),
        )
    except subprocess.TimeoutExpired as error:
        raise HarnessFailure(f"{stage} timed out") from error
    if result.returncode != 0:
        raise HarnessFailure(
            failure_message(
                stage, result.returncode, result.stderr, diagnostic_redactions
            )
        )
    return result.stdout


def reports_rust_implementation(output: bytes) -> bool:
    return any(
        line.split(b";", 1)[0] == b"Implementation: Rust"
        for line in output.splitlines()
    )


def run_plist(argv: list[str], deadline: Deadline, stage: str) -> dict[str, Any]:
    raw = run(argv, deadline, stage)
    try:
        value = plistlib.loads(raw)
    except (plistlib.InvalidFileException, ValueError, TypeError, ExpatError) as error:
        raise HarnessFailure(f"{stage} returned invalid plist data") from error
    if not isinstance(value, dict):
        raise HarnessFailure(f"{stage} returned a non-dictionary plist")
    return value


def image_identity(path: Path) -> tuple[int, int, int]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise HarnessFailure("owned image path is no longer a regular file")
    return info.st_dev, info.st_ino, info.st_size


def node_identity(path: Path, expected_type: int) -> tuple[int, int, int, int]:
    info = path.lstat()
    kind = stat.S_IFMT(info.st_mode)
    if kind != expected_type:
        raise HarnessFailure("disk node has an unexpected file type")
    return info.st_dev, info.st_ino, info.st_rdev, kind


def image_entities(record: dict[str, Any]) -> list[dict[str, Any]]:
    entities = record.get("system-entities")
    if not isinstance(entities, list) or any(
        not isinstance(item, dict) for item in entities
    ):
        raise HarnessFailure("hdiutil plist has invalid system entities")
    return entities


def whole_device_entries(entities: list[dict[str, Any]]) -> list[str]:
    result: list[str] = []
    for entity in entities:
        device = entity.get("dev-entry")
        if isinstance(device, str) and WHOLE_DEVICE.fullmatch(device):
            result.append(device)
        mountpoint = entity.get("mount-point")
        if mountpoint not in (None, ""):
            raise HarnessFailure("hdiutil unexpectedly mounted a raw image")
    return result


def image_binding_record(
    info: dict[str, Any], image: Path, device: str
) -> dict[str, Any] | None:
    records = info.get("images")
    if not isinstance(records, list):
        raise HarnessFailure("hdiutil info plist has no images array")
    expected_path = os.path.realpath(image)
    matching_paths: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        image_path = record.get("image-path")
        if (
            not isinstance(image_path, str)
            or os.path.realpath(image_path) != expected_path
        ):
            continue
        matching_paths.append(record)
    if len(matching_paths) != 1:
        return None
    device_records = []
    for record in records:
        if not isinstance(record, dict):
            continue
        if any(entity.get("dev-entry") == device for entity in image_entities(record)):
            device_records.append(record)
    if len(device_records) != 1 or device_records[0] is not matching_paths[0]:
        return None
    entries = [
        entity.get("dev-entry")
        for entity in image_entities(matching_paths[0])
        if isinstance(entity.get("dev-entry"), str)
    ]
    return matching_paths[0] if entries.count(device) == 1 else None


def disk_properties(
    value: dict[str, Any], device: str, accepted_nodes: set[str] | None = None
) -> tuple[int, int]:
    identifier = Path(device).name
    accepted_nodes = accepted_nodes or {device}
    identifiers = {Path(node).name for node in accepted_nodes}
    whole = value.get("WholeDisk", value.get("Whole"))
    if (
        identifier not in identifiers
        or value.get("DeviceIdentifier") not in identifiers
        or value.get("DeviceNode") not in accepted_nodes
        or whole is not True
        or value.get("VirtualOrPhysical") != "Virtual"
    ):
        raise HarnessFailure("diskutil did not identify the exact virtual whole disk")
    capacity = value.get("TotalSize", value.get("Size"))
    sector = value.get("DeviceBlockSize")
    if (
        not isinstance(capacity, int)
        or not isinstance(sector, int)
        or capacity != IMAGE_BYTES
        or sector <= 0
        or capacity % sector != 0
    ):
        raise HarnessFailure("virtual disk capacity or sector size is unexpected")
    return capacity, sector


def _self_check() -> None:
    """Exercise plist predicates without invoking any host disk utility."""
    image = Path("/private/fixture/source.raw")
    info = {
        "images": [
            {
                "image-path": str(image),
                "system-entities": [{"dev-entry": "/dev/disk42"}],
            }
        ]
    }
    if image_binding_record(info, image, "/dev/disk42") is None:
        raise HarnessFailure("internal binding self-check failed")
    if image_binding_record(info, image, "/dev/disk0") is not None:
        raise HarnessFailure("internal mismatched-device self-check failed")
    ambiguous = {
        "images": info["images"]
        + [
            {
                "image-path": "/private/fixture/other.raw",
                "system-entities": [{"dev-entry": "/dev/disk42"}],
            }
        ]
    }
    if image_binding_record(ambiguous, image, "/dev/disk42") is not None:
        raise HarnessFailure("internal duplicate-device self-check failed")
    duplicate_path = {"images": info["images"] + [dict(info["images"][0])]}
    if image_binding_record(duplicate_path, image, "/dev/disk42") is not None:
        raise HarnessFailure("internal duplicate-image self-check failed")
    if whole_device_entries([{"dev-entry": "/dev/disk42s1"}]):
        raise HarnessFailure("internal partition rejection self-check failed")
    if disk_properties(
        {
            "DeviceIdentifier": "disk42",
            "DeviceNode": "/dev/disk42",
            "WholeDisk": True,
            "VirtualOrPhysical": "Virtual",
            "TotalSize": IMAGE_BYTES,
            "DeviceBlockSize": 512,
        },
        "/dev/disk42",
    ) != (IMAGE_BYTES, 512):
        raise HarnessFailure("internal disk metadata self-check failed")
    try:
        disk_properties(
            {
                "DeviceIdentifier": "disk42",
                "DeviceNode": "/dev/disk42",
                "WholeDisk": True,
                "VirtualOrPhysical": "Physical",
                "TotalSize": IMAGE_BYTES,
                "DeviceBlockSize": 512,
            },
            "/dev/disk42",
        )
    except HarnessFailure:
        pass
    else:
        raise HarnessFailure("internal physical-device rejection self-check failed")
    controlled_path = "/runner/temp/zupt-virtual-disk/device"
    product_failure = failure_message(
        "Rust disk backup",
        2,
        b"prior output\n"
        + controlled_path.encode()
        + b"\n::error::untrusted\x1b[31m failure",
        (controlled_path,),
    )
    diagnostic = product_failure.partition("stderr tail: ")[2]
    if (
        controlled_path in product_failure
        or "\n" in diagnostic
        or "\x1b" in diagnostic
        or len(diagnostic.encode("utf-8")) > 4096
    ):
        raise HarnessFailure("internal CLI diagnostic sanitization self-check failed")
    if (
        product_failure.startswith("::")
        or "\n" in product_failure
        or "::" in diagnostic
        or "##[" in diagnostic
    ):
        raise HarnessFailure("internal workflow-command sanitization self-check failed")
    large_failure = failure_message("Rust disk restore", 2, b"x" * 5000, ("/tmp",))
    large_diagnostic = large_failure.partition("stderr tail: ")[2]
    if len(large_diagnostic.encode("utf-8")) > 4096:
        raise HarnessFailure("internal diagnostic size self-check failed")
    system_failure = failure_message(
        "diskutil info", 1, b"system utility stderr must remain suppressed"
    )
    if "system utility stderr" in system_failure:
        raise HarnessFailure(
            "internal system-tool stderr suppression self-check failed"
        )
    if not reports_rust_implementation(
        b"zupt\nImplementation: Rust; migration incomplete\n"
    ):
        raise HarnessFailure("internal Rust implementation banner self-check failed")
    if reports_rust_implementation(b"Implementation: C; migration incomplete\n"):
        raise HarnessFailure("internal non-Rust banner rejection self-check failed")
    if reports_rust_implementation(
        b"prefix Implementation: Rust; migration incomplete\n"
    ):
        raise HarnessFailure("internal partial banner rejection self-check failed")


@dataclass
class Attachment:
    image: Path
    image_id: tuple[int, int, int]
    block: str
    raw: Path
    block_id: tuple[int, int, int, int]
    raw_id: tuple[int, int, int, int]
    capacity: int
    sector: int
    readonly: bool
    attached: bool = True
    detach_attempted: bool = False


def validate_attachment(attachment: Attachment, deadline: Deadline) -> None:
    if image_identity(attachment.image) != attachment.image_id:
        raise HarnessFailure("owned image identity or size changed")
    info = run_plist(["hdiutil", "info", "-plist"], deadline, "hdiutil info")
    image_record = image_binding_record(info, attachment.image, attachment.block)
    if image_record is None:
        raise HarnessFailure("image no longer maps uniquely to its recorded whole disk")
    properties = run_plist(
        ["diskutil", "info", "-plist", attachment.block], deadline, "diskutil info"
    )
    if disk_properties(properties, attachment.block) != (
        attachment.capacity,
        attachment.sector,
    ):
        raise HarnessFailure("disk identity or geometry changed")
    if node_identity(Path(attachment.block), stat.S_IFBLK) != attachment.block_id:
        raise HarnessFailure("block device node identity changed")
    if node_identity(attachment.raw, stat.S_IFCHR) != attachment.raw_id:
        raise HarnessFailure("raw device node identity changed")
    raw_properties = run_plist(
        ["diskutil", "info", "-plist", str(attachment.raw)],
        deadline,
        "diskutil raw-node info",
    )
    if disk_properties(
        raw_properties,
        attachment.block,
        accepted_nodes={attachment.block, str(attachment.raw)},
    ) != (attachment.capacity, attachment.sector):
        raise HarnessFailure("raw node does not identify the same virtual whole disk")
    if os.minor(attachment.block_id[2]) != os.minor(attachment.raw_id[2]):
        raise HarnessFailure("block and raw nodes have different kernel device numbers")
    writeable = image_record.get("writeable")
    if writeable is not (not attachment.readonly):
        raise HarnessFailure("image attachment write mode changed")


def create_image(path: Path, pattern: bool) -> str:
    digest = hashlib.sha256()
    zeroes = bytes(CHUNK_BYTES)
    with path.open("xb") as image:
        os.fchmod(image.fileno(), 0o600)
        remaining = IMAGE_BYTES
        chunk_index = 0
        while remaining:
            count = min(CHUNK_BYTES, remaining)
            if pattern:
                seed = b"zupt-macos-virtual-disk-v1" + chunk_index.to_bytes(8, "little")
                chunk = hashlib.shake_256(seed).digest(count)
            else:
                chunk = zeroes[:count]
            image.write(chunk)
            digest.update(chunk)
            remaining -= count
            chunk_index += 1
        image.flush()
        os.fsync(image.fileno())
    return digest.hexdigest()


def attach_image(
    image: Path, expected_digest: str, readonly: bool, deadline: Deadline
) -> Attachment:
    before = image_identity(image)
    command = [
        "hdiutil",
        "attach",
        "-nomount",
        "-nobrowse",
        "-noautoopen",
        "-plist",
        "-imagekey",
        "diskimage-class=CRawDiskImage",
    ]
    command.append("-readonly" if readonly else "-readwrite")
    command.append(str(image))
    raw_plist = run(command, deadline, "hdiutil attach")
    try:
        attached = plistlib.loads(raw_plist)
    except (plistlib.InvalidFileException, ValueError, TypeError, ExpatError) as error:
        raise HarnessFailure("hdiutil attach returned invalid plist data") from error
    if not isinstance(attached, dict):
        raise HarnessFailure("hdiutil attach returned a non-dictionary plist")
    candidates = whole_device_entries(image_entities(attached))
    if len(candidates) != 1:
        raise HarnessFailure("hdiutil did not return exactly one whole disk")
    block = candidates[0]
    info = run_plist(["hdiutil", "info", "-plist"], deadline, "hdiutil info")
    image_record = image_binding_record(info, image, block)
    if image_record is None:
        raise HarnessFailure("attached device is not uniquely bound to the owned image")
    if whole_device_entries(image_entities(attached)) != [block]:
        raise HarnessFailure("attach plist has an ambiguous whole-device list")
    if image_identity(image) != before:
        raise HarnessFailure("owned image changed while attaching")
    properties = run_plist(
        ["diskutil", "info", "-plist", block], deadline, "diskutil info"
    )
    capacity, sector = disk_properties(properties, block)
    if capacity != before[2] or expected_digest != hash_file(image):
        raise HarnessFailure("attached raw image does not match its owned contents")
    identifier = Path(block).name
    raw = Path("/dev") / f"r{identifier}"
    attachment = Attachment(
        image=image,
        image_id=before,
        block=block,
        raw=raw,
        block_id=node_identity(Path(block), stat.S_IFBLK),
        raw_id=node_identity(raw, stat.S_IFCHR),
        capacity=capacity,
        sector=sector,
        readonly=readonly,
    )
    validate_attachment(attachment, deadline)
    return attachment


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as image:
        while block := image.read(CHUNK_BYTES):
            digest.update(block)
    return digest.hexdigest()


def compare_files(left: Path, right: Path) -> bool:
    if left.stat().st_size != right.stat().st_size:
        return False
    with left.open("rb") as first, right.open("rb") as second:
        while True:
            left_block = first.read(CHUNK_BYTES)
            right_block = second.read(CHUNK_BYTES)
            if left_block != right_block:
                return False
            if not left_block:
                return True


def detach_owned(attachment: Attachment, deadline: Deadline) -> None:
    if attachment.detach_attempted:
        raise HarnessFailure("detach was already attempted; refusing a second detach")
    validate_attachment(attachment, deadline)
    attachment.detach_attempted = True
    run(["hdiutil", "detach", attachment.block], deadline, "hdiutil detach")
    info = run_plist(
        ["hdiutil", "info", "-plist"], deadline, "hdiutil info after detach"
    )
    records = info.get("images")
    if not isinstance(records, list):
        raise HarnessFailure("hdiutil info plist has no images array after detach")
    if any(
        isinstance(record, dict)
        and isinstance(record.get("image-path"), str)
        and os.path.realpath(record["image-path"]) == os.path.realpath(attachment.image)
        for record in records
    ):
        raise HarnessFailure("owned image remains attached after detach")
    attachment.attached = False


def check_runner(executable: Path) -> Path:
    if sys.platform != "darwin":
        raise HarnessFailure("this test is only permitted on macOS")
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or not os.environ.get("RUNNER_TEMP")
    ):
        raise HarnessFailure(
            "refusing disk attachment outside a GitHub-hosted macOS runner"
        )
    resolved = executable.resolve(strict=True)
    if not stat.S_ISREG(resolved.stat().st_mode) or not os.access(resolved, os.X_OK):
        raise HarnessFailure("the sole argument must be an executable regular file")
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if not runner_temp.is_dir():
        raise HarnessFailure("RUNNER_TEMP is not a directory")
    return runner_temp


def main(argv: list[str]) -> int:
    _self_check()
    if len(argv) != 2:
        raise HarnessFailure("usage: test_macos_virtual_disk.py EXECUTABLE")
    executable = Path(argv[1])
    runner_temp = check_runner(executable)
    work = Path(tempfile.mkdtemp(prefix="zupt-virtual-disk-", dir=runner_temp))
    work_info = work.lstat()
    if (
        not stat.S_ISDIR(work_info.st_mode)
        or work_info.st_uid != os.getuid()
        or stat.S_IMODE(work_info.st_mode) != 0o700
        or work.parent != runner_temp
    ):
        raise HarnessFailure("private runner fixture directory failed validation")

    deadline = Deadline()
    version_output = run(
        [str(executable), "--version"],
        deadline,
        "Rust CLI version",
        diagnostic_redactions=(str(executable), str(work)),
    )
    if not reports_rust_implementation(version_output):
        raise HarnessFailure("executable does not report the Rust implementation")

    source = work / "source.raw"
    target = work / "target.raw"
    archive = work / "disk.zupt"
    source_hash: str | None = None
    target_hash: str | None = None
    source_id: tuple[int, int, int] | None = None
    target_id: tuple[int, int, int] | None = None
    archive_id: tuple[int, int, int] | None = None
    source_attachment: Attachment | None = None
    target_attachment: Attachment | None = None
    attachment_uncertain = False
    primary_error: BaseException | None = None
    try:
        source_hash = create_image(source, pattern=True)
        source_id = image_identity(source)
        target_hash = create_image(target, pattern=False)
        target_id = image_identity(target)
        # An attach command that returns an unusable plist is treated as
        # ambiguous; cleanup will preserve both images instead of guessing.
        attachment_uncertain = True
        source_attachment = attach_image(source, source_hash, True, deadline)
        attachment_uncertain = False
        attachment_uncertain = True
        target_attachment = attach_image(target, target_hash, False, deadline)
        attachment_uncertain = False
        if source_attachment.raw_id == target_attachment.raw_id:
            raise HarnessFailure("source and target resolve to the same device node")

        validate_attachment(source_attachment, deadline)
        validate_attachment(target_attachment, deadline)
        run(
            [
                str(executable),
                "disk",
                "backup",
                str(archive),
                str(source_attachment.raw),
            ],
            deadline,
            "Rust disk backup",
            diagnostic_redactions=(
                str(executable),
                str(work),
                str(source),
                str(target),
                str(archive),
                source_attachment.block,
                str(source_attachment.raw),
            ),
        )
        try:
            archive_info = archive.lstat()
        except FileNotFoundError as error:
            raise HarnessFailure("disk backup did not create an archive") from error
        if (
            not stat.S_ISREG(archive_info.st_mode)
            or archive_info.st_size > ARCHIVE_LIMIT
        ):
            raise HarnessFailure("disk backup archive exceeds the size budget")
        archive_id = (archive_info.st_dev, archive_info.st_ino, archive_info.st_size)

        validate_attachment(source_attachment, deadline)
        validate_attachment(target_attachment, deadline)
        run(
            [
                str(executable),
                "disk",
                "restore",
                str(archive),
                str(target_attachment.raw),
            ],
            deadline,
            "Rust disk restore",
            diagnostic_redactions=(
                str(executable),
                str(work),
                str(source),
                str(target),
                str(archive),
                source_attachment.block,
                str(source_attachment.raw),
                target_attachment.block,
                str(target_attachment.raw),
            ),
        )
        validate_attachment(source_attachment, deadline)
        validate_attachment(target_attachment, deadline)

        detach_owned(target_attachment, deadline)
        detach_owned(source_attachment, deadline)
        if hash_file(source) != source_hash or not compare_files(source, target):
            raise HarnessFailure(
                "restored raw image differs from the deterministic source"
            )
    except (
        HarnessFailure,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
        SystemExit,
    ) as error:
        primary_error = error

    cleanup_ok = not attachment_uncertain
    cleanup_reason = ""
    for attachment in (target_attachment, source_attachment):
        if attachment is not None and attachment.attached:
            if attachment.detach_attempted:
                cleanup_ok = False
                continue
            try:
                detach_owned(attachment, deadline)
            except (OSError, HarnessFailure) as error:
                cleanup_ok = False
                cleanup_reason = f"detach cleanup failed ({type(error).__name__})"

    if cleanup_ok:
        try:
            image_cleanup: list[tuple[Path, tuple[int, int, int]]] = []
            for image, identity in ((source, source_id), (target, target_id)):
                try:
                    info = image.lstat()
                except FileNotFoundError:
                    continue
                if identity is None:
                    raise HarnessFailure(
                        "refusing to remove an image without a recorded identity"
                    )
                if (
                    not stat.S_ISREG(info.st_mode)
                    or (
                        info.st_dev,
                        info.st_ino,
                        info.st_size,
                    )
                    != identity
                ):
                    raise HarnessFailure(
                        "refusing to remove an image whose identity changed"
                    )
                image_cleanup.append((image, identity))

            archive_cleanup: Path | None = None
            try:
                archive_info = archive.lstat()
            except FileNotFoundError:
                pass
            else:
                if archive_id is None:
                    raise HarnessFailure(
                        "refusing to remove an archive without a recorded identity"
                    )
                if (
                    not stat.S_ISREG(archive_info.st_mode)
                    or (
                        archive_info.st_dev,
                        archive_info.st_ino,
                        archive_info.st_size,
                    )
                    != archive_id
                ):
                    raise HarnessFailure(
                        "refusing to remove an archive whose identity changed"
                    )
                archive_cleanup = archive

            for image, identity in image_cleanup:
                if image_identity(image) != identity:
                    raise HarnessFailure("owned image changed before cleanup")
            if archive_cleanup is not None:
                archive_info = archive_cleanup.lstat()
                if archive_id != (
                    archive_info.st_dev,
                    archive_info.st_ino,
                    archive_info.st_size,
                ):
                    raise HarnessFailure("owned archive changed before cleanup")
                archive_cleanup.unlink()
            for image, _ in image_cleanup:
                image.unlink()
            work.rmdir()
        except (OSError, HarnessFailure) as error:
            cleanup_ok = False
            cleanup_reason = f"fixture cleanup failed ({type(error).__name__})"

    if not cleanup_ok:
        print(
            "Preserving the private runner fixture because cleanup was not verified.",
            file=sys.stderr,
        )
    if primary_error is not None:
        if not cleanup_ok:
            print(
                f"{cleanup_reason or 'Attachment cleanup was ambiguous'}; "
                "the original failure is preserved.",
                file=sys.stderr,
            )
        raise primary_error
    if not cleanup_ok:
        raise HarnessFailure("virtual disk test cleanup was not verified")

    print("PASS: Rust disk backup/restore matched two owned virtual raw images")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except HarnessFailure as error:
        print(f"FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        print(
            f"FAIL: unexpected {type(error).__name__} in virtual disk test",
            file=sys.stderr,
        )
        raise SystemExit(1)
