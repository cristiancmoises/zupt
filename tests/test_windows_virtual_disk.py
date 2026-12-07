# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Cristian Cezar Moisés
"""Exercise Rust raw-disk backup/restore on an owned, read-only Windows VHD.

This is a standalone hosted-runner test, not a general local test. It creates
a fixed 16 MiB VHD inside RUNNER_TEMP, writes a known payload, attaches it
read-only without a drive letter, backs up the returned \\\\.\\PhysicalDriveN
with the CLI, restores the archive to a regular file and compares the bytes.
The VHD file must be unchanged afterwards.

usage: test_windows_virtual_disk.py ZUPT.EXE
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import random
import re
import subprocess
import sys
import uuid
from ctypes import wintypes
from pathlib import Path

IMAGE_BYTES = 16 * 1024 * 1024
VHD_FOOTER_BYTES = 512
SECTOR_BYTES = 512
CLI_TIMEOUT = 90

VIRTUAL_STORAGE_TYPE_DEVICE_VHD = 2
VENDOR_MICROSOFT = uuid.UUID("ec984aec-a0f9-47e9-901f-71415a66345b")
VIRTUAL_DISK_ACCESS_ATTACH_RO = 0x00010000
VIRTUAL_DISK_ACCESS_DETACH = 0x00040000
VIRTUAL_DISK_ACCESS_GET_INFO = 0x00080000
VIRTUAL_DISK_ACCESS_CREATE = 0x00100000
CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION = 0x1
ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY = 0x1
ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER = 0x2
PHYSICAL_DRIVE = re.compile(r"\\\\\.\\PHYSICALDRIVE(0|[1-9][0-9]*)\Z", re.IGNORECASE)


class GUID(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_ubyte * 16)]

    @classmethod
    def of(cls, value: uuid.UUID) -> "GUID":
        guid = cls()
        ctypes.memmove(guid.bytes, value.bytes_le, 16)
        return guid


class VirtualStorageType(ctypes.Structure):
    _fields_ = [("DeviceId", wintypes.ULONG), ("VendorId", GUID)]


class CreateVersion1(ctypes.Structure):
    _fields_ = [
        ("UniqueId", GUID),
        ("MaximumSize", ctypes.c_uint64),
        ("BlockSizeInBytes", wintypes.ULONG),
        ("SectorSizeInBytes", wintypes.ULONG),
        ("ParentPath", wintypes.LPCWSTR),
        ("SourcePath", wintypes.LPCWSTR),
    ]


class CreateUnion(ctypes.Union):
    # Later parameter versions are larger; reserve their space as zero bytes.
    _fields_ = [("Version1", CreateVersion1), ("_space", ctypes.c_ubyte * 512)]


class CreateParameters(ctypes.Structure):
    _fields_ = [("Version", ctypes.c_int), ("u", CreateUnion)]


class OpenUnion(ctypes.Union):
    _fields_ = [("RWDepth", wintypes.ULONG), ("_space", ctypes.c_ubyte * 64)]


class OpenParameters(ctypes.Structure):
    _fields_ = [("Version", ctypes.c_int), ("u", OpenUnion)]


class AttachUnion(ctypes.Union):
    _fields_ = [("Reserved", wintypes.ULONG), ("_space", ctypes.c_uint64 * 8)]


class AttachParameters(ctypes.Structure):
    _fields_ = [("Version", ctypes.c_int), ("u", AttachUnion)]


def fail(message: str) -> "None":
    raise SystemExit(f"FAIL: {message}")


def hosted_runner_work() -> Path:
    if os.environ.get("GITHUB_ACTIONS", "").lower() != "true" or \
            os.environ.get("RUNNER_ENVIRONMENT", "").lower() != "github-hosted":
        print("SKIP: owned VHD attachment runs only on a GitHub-hosted Windows runner")
        raise SystemExit(0)
    temp = os.environ.get("RUNNER_TEMP")
    if not temp:
        fail("RUNNER_TEMP is not set")
    work = Path(temp).resolve() / f"zupt-vhd-{uuid.uuid4().hex}"
    work.mkdir()
    return work


def payload() -> bytes:
    # Zero first and last sectors so Windows sees no partition structures.
    data = bytearray(random.Random(0x5A5054).randbytes(IMAGE_BYTES))
    data[:SECTOR_BYTES] = bytes(SECTOR_BYTES)
    data[-SECTOR_BYTES:] = bytes(SECTOR_BYTES)
    return bytes(data)


def run_cli(cli: str, work: Path, *arguments: str) -> None:
    result = subprocess.run([cli, *arguments], cwd=work, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=CLI_TIMEOUT, check=False)
    if result.returncode != 0:
        tail = result.stderr[-2048:].decode("utf-8", errors="replace")
        fail(f"zupt {arguments[0]} {arguments[1]} exited {result.returncode}: {tail}")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str]) -> int:
    if sys.platform != "win32":
        print("SKIP: VHD attachment requires Windows")
        return 0
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    cli = str(Path(argv[1]).resolve(strict=True))
    work = hosted_runner_work()
    vhd = work / "fixture.vhd"

    virtdisk = ctypes.WinDLL("virtdisk", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    virtdisk.CreateVirtualDisk.restype = wintypes.DWORD
    virtdisk.CreateVirtualDisk.argtypes = [
        ctypes.POINTER(VirtualStorageType), wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p,
        ctypes.c_int, wintypes.ULONG, ctypes.POINTER(CreateParameters), ctypes.c_void_p,
        ctypes.POINTER(wintypes.HANDLE)]
    virtdisk.OpenVirtualDisk.restype = wintypes.DWORD
    virtdisk.OpenVirtualDisk.argtypes = [
        ctypes.POINTER(VirtualStorageType), wintypes.LPCWSTR, ctypes.c_int, ctypes.c_int,
        ctypes.POINTER(OpenParameters), ctypes.POINTER(wintypes.HANDLE)]
    virtdisk.AttachVirtualDisk.restype = wintypes.DWORD
    virtdisk.AttachVirtualDisk.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_int, wintypes.ULONG,
        ctypes.POINTER(AttachParameters), ctypes.c_void_p]
    virtdisk.GetVirtualDiskPhysicalPath.restype = wintypes.DWORD
    virtdisk.GetVirtualDiskPhysicalPath.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG), wintypes.LPWSTR]
    virtdisk.DetachVirtualDisk.restype = wintypes.DWORD
    virtdisk.DetachVirtualDisk.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.ULONG]

    storage = VirtualStorageType(VIRTUAL_STORAGE_TYPE_DEVICE_VHD, GUID.of(VENDOR_MICROSOFT))
    create = CreateParameters()
    create.Version = 1
    create.u.Version1.UniqueId = GUID.of(uuid.uuid4())
    create.u.Version1.MaximumSize = IMAGE_BYTES
    create.u.Version1.SectorSizeInBytes = SECTOR_BYTES
    handle = wintypes.HANDLE()
    status = virtdisk.CreateVirtualDisk(
        ctypes.byref(storage), str(vhd), VIRTUAL_DISK_ACCESS_CREATE, None,
        CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION, 0, ctypes.byref(create), None,
        ctypes.byref(handle))
    if status:
        fail(f"CreateVirtualDisk returned {status}")
    kernel32.CloseHandle(handle)
    if vhd.stat().st_size != IMAGE_BYTES + VHD_FOOTER_BYTES:
        fail("fixed VHD has an unexpected size")
    footer = vhd.read_bytes()[IMAGE_BYTES:]
    if footer[:8] != b"conectix":
        fail("fixed VHD footer is missing")

    expected = payload()
    with open(vhd, "r+b") as stream:
        stream.write(expected)
        stream.flush()
        os.fsync(stream.fileno())
    if vhd.read_bytes()[IMAGE_BYTES:] != footer:
        fail("writing the payload changed the VHD footer")
    before = digest(vhd)

    opened = OpenParameters()
    opened.Version = 1
    disk = wintypes.HANDLE()
    access = VIRTUAL_DISK_ACCESS_ATTACH_RO | VIRTUAL_DISK_ACCESS_GET_INFO | VIRTUAL_DISK_ACCESS_DETACH
    status = virtdisk.OpenVirtualDisk(ctypes.byref(storage), str(vhd), access, 0,
                                      ctypes.byref(opened), ctypes.byref(disk))
    if status:
        fail(f"OpenVirtualDisk returned {status}")
    attached = False
    try:
        attach = AttachParameters()
        attach.Version = 1
        flags = ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY | ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER
        status = virtdisk.AttachVirtualDisk(disk, None, flags, 0, ctypes.byref(attach), None)
        if status:
            fail(f"AttachVirtualDisk returned {status}")
        attached = True
        buffer = ctypes.create_unicode_buffer(1024)
        size = wintypes.ULONG(ctypes.sizeof(buffer))
        status = virtdisk.GetVirtualDiskPhysicalPath(disk, ctypes.byref(size), buffer)
        if status:
            fail(f"GetVirtualDiskPhysicalPath returned {status}")
        device = buffer.value
        if not PHYSICAL_DRIVE.match(device):
            fail("attached VHD did not return a physical drive path")
        run_cli(cli, work, "disk", "backup", "backup.zupt", device)
    finally:
        if attached:
            status = virtdisk.DetachVirtualDisk(disk, 0, 0)
            if status:
                print(f"FAIL: DetachVirtualDisk returned {status}; fixture retained",
                      file=sys.stderr)
        kernel32.CloseHandle(disk)

    run_cli(cli, work, "disk", "restore", "backup.zupt", "restored.img")
    restored = work / "restored.img"
    if restored.read_bytes() != expected:
        fail("restored image differs from the VHD payload")
    if digest(vhd) != before:
        fail("read-only attachment or backup modified the VHD file")
    print("PASS: raw backup and restore of a read-only owned VHD")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
