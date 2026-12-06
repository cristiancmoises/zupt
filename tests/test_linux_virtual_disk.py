# SPDX-License-Identifier: AGPL-3.0-or-later
"""Required native Linux disk checks, confined to owned hosted-runner images."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

IMAGE_BYTES = 2 * 1024 * 1024
LOOP_NAME = re.compile(r"/dev/loop[0-9]+\Z")
COLUMNS = "NAME,BACK-FILE,BACK-INO,BACK-MAJ:MIN,RO,OFFSET,SIZELIMIT,PARTSCAN"


def run(
    args: list[str], *, deadline: float, success: bool = True
) -> subprocess.CompletedProcess[bytes]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("native disk test time budget expired")
    result = subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=min(90, remaining),
        check=False,
    )
    if success and result.returncode:
        raise RuntimeError(
            f"{Path(args[0]).name} failed (exit {result.returncode}): "
            f"{result.stderr[-1024:]!r}"
        )
    return result


def verify_binding(record: dict, node: str, image: Path, readonly: bool) -> None:
    info = image.lstat()
    record = dict(record)
    record["back-maj:min"] = str(record.get("back-maj:min", "")).strip()
    expected = {
        "name": node,
        "back-file": str(image),
        "back-ino": info.st_ino,
        "back-maj:min": f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}",
        "ro": readonly,
        "offset": 0,
        "sizelimit": 0,
        "partscan": False,
    }
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or record != expected:
        raise RuntimeError("loop device does not match the owned, unpartitioned image")


class Loop:
    def __init__(self, image: Path, readonly: bool, deadline: float):
        self.image = image
        self.readonly = readonly
        self.deadline = deadline
        self.fd = -1
        self.node = ""
        args = ["losetup", "--find", "--show", "--nooverlap"]
        if readonly:
            args.append("--read-only")
        node = run([*args, str(image)], deadline=deadline).stdout.decode().strip()
        if not LOOP_NAME.fullmatch(node):
            raise RuntimeError("losetup did not return a canonical loop device")
        self.node = node
        try:
            self.fd = os.open(node, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            self.identity = os.fstat(self.fd)
            self.verify()
        except BaseException:
            self.close(deadline + 30)
            raise

    def verify(self, deadline: float | None = None) -> None:
        node_info = os.lstat(self.node)
        if (
            not stat.S_ISBLK(node_info.st_mode)
            or node_info.st_rdev != self.identity.st_rdev
            or node_info.st_dev != self.identity.st_dev
            or node_info.st_ino != self.identity.st_ino
        ):
            raise RuntimeError("held loop device identity changed")
        rows = json.loads(
            run(
                ["losetup", "--json", "--list", "--output", COLUMNS, self.node],
                deadline=self.deadline if deadline is None else deadline,
            ).stdout
        )["loopdevices"]
        if len(rows) != 1:
            raise RuntimeError("loop device binding is missing or ambiguous")
        verify_binding(rows[0], self.node, self.image, self.readonly)

    def close(self, deadline: float) -> None:
        try:
            if self.fd >= 0:
                self.verify(deadline)
                # Detach only this identity-checked fixture. The held descriptor
                # prevents loop-number reuse until the lazy detach completes.
                run(["losetup", "--detach", self.node], deadline=deadline)
        finally:
            if self.fd >= 0:
                os.close(self.fd)
                self.fd = -1


def main() -> None:
    if (
        sys.platform != "linux"
        or os.geteuid() != 0
        or os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or len(sys.argv) != 2
    ):
        raise RuntimeError("requires a root process on a hosted Linux runner")
    # A runner-owned parent lets that user rename even a root-owned child.
    # Root-owned /tmp with the sticky bit protects this root-owned fixture.
    root_info = Path("/").lstat()
    temporary_info = Path("/tmp").lstat()
    if (
        root_info.st_uid != 0
        or root_info.st_mode & 0o022
        or not stat.S_ISDIR(temporary_info.st_mode)
        or temporary_info.st_uid != 0
        or (
            temporary_info.st_mode & 0o022 and not temporary_info.st_mode & stat.S_ISVTX
        )
    ):
        raise RuntimeError("requires a protected root-owned temporary directory")
    deadline = time.monotonic() + 270
    cli = str(Path(sys.argv[1]).resolve(strict=True))
    version = run([cli, "--version"], deadline=deadline).stdout
    if not any(
        line.split(b";", 1)[0] == b"Implementation: Rust"
        for line in version.splitlines()
    ):
        raise RuntimeError("native disk checks require the Rust CLI")
    # Retain failure evidence on the ephemeral runner; never remove an image
    # whose detach failed. No directory or device supplied by the caller is used.
    work = Path(tempfile.mkdtemp(prefix="zupt-linux-disk-", dir="/tmp"))
    pattern = bytes(range(256)) * (IMAGE_BYTES // 256)
    pattern = bytes(512) + pattern[512:-512] + bytes(512)
    source = work / "source.img"
    target = work / "target.img"
    small = work / "small.img"
    source.write_bytes(pattern)
    target.write_bytes(b"T" * (IMAGE_BYTES + 65536))
    small.write_bytes(b"S" * 65536)
    loops: list[Loop] = []
    try:
        for path, readonly in ((source, True), (target, False), (small, False)):
            loops.append(Loop(path, readonly, deadline))
        src, dst, short = loops
        archive = str(work / "backup.zupt")
        src.verify()
        run(
            [cli, "disk", "backup", "-s", "-b", "65536", archive, src.node],
            deadline=deadline,
        )
        run([cli, "test", archive], deadline=deadline)
        short.verify()
        rejected = run(
            [cli, "disk", "restore", archive, short.node],
            deadline=deadline,
            success=False,
        )
        if (
            not rejected.returncode
            or b"exceeds restore device capacity" not in rejected.stderr
        ):
            raise RuntimeError(
                "undersized loop device was not rejected by the capacity guard"
            )
        if small.read_bytes() != b"S" * 65536:
            raise RuntimeError("rejected restore changed the undersized device")
        corrupt = work / "corrupt.zupt"
        corrupt.write_bytes(Path(archive).read_bytes()[:-1])
        dst.verify()
        rejected = run(
            [cli, "disk", "restore", str(corrupt), dst.node],
            deadline=deadline,
            success=False,
        )
        if not rejected.returncode or target.read_bytes() != b"T" * (
            IMAGE_BYTES + 65536
        ):
            raise RuntimeError(
                "invalid archive was accepted or changed the target device"
            )
        dst.verify()
        run([cli, "disk", "restore", archive, dst.node], deadline=deadline)
        if target.read_bytes() != pattern + b"T" * 65536:
            raise RuntimeError("raw restore bytes or trailing device sentinel differ")
        if source.read_bytes() != pattern:
            raise RuntimeError("read-only backup source changed")
        for loop in loops:
            loop.verify()
    finally:
        failures = []
        for loop in reversed(loops):
            try:
                loop.close(deadline + 30)
            except (
                OSError,
                ValueError,
                RuntimeError,
                subprocess.SubprocessError,
            ) as error:
                failures.append(type(error).__name__)
        if failures:
            raise RuntimeError("could not verify and detach all owned loop devices")
    print(
        "PASS: Linux owned loop backup/restore, capacity, corruption and unchanged-tail guards"
    )


if __name__ == "__main__":
    main()
