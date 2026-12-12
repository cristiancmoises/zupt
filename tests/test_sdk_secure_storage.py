# SPDX-License-Identifier: AGPL-3.0-or-later
"""Inspect secure storage at the allocator boundary in a fresh SDK process."""

import argparse
import ctypes as c
from pathlib import Path

Pointer = c.c_void_p
Malloc = c.CFUNCTYPE(Pointer, Pointer, c.c_size_t)
Free = c.CFUNCTYPE(None, Pointer, Pointer)
Realloc = c.CFUNCTYPE(Pointer, Pointer, Pointer, c.c_size_t)


class Allocator(c.Structure):
    _fields_ = [
        ("malloc_fn", Malloc),
        ("free_fn", Free),
        ("realloc_fn", Realloc),
        ("userdata", Pointer),
    ]


def check(library: Path, preview: bool) -> None:
    sdk = c.CDLL(str(library.resolve()))
    install = sdk.zuptsdk_set_allocator
    install.argtypes = [c.POINTER(Allocator)]
    install.restype = c.c_int
    copy = sdk.zuptsdk_secure_buf_from_data
    copy.argtypes = [c.POINTER(c.c_ubyte), c.c_size_t, c.POINTER(Pointer)]
    copy.restype = c.c_int
    destroy = sdk.zuptsdk_secure_buf_destroy
    destroy.argtypes = [Pointer]
    destroy.restype = None

    # Keep the allocations alive until the call returns. Record results
    # outside assertions because ctypes cannot propagate callback exceptions.
    blocks = {}
    released = []
    unexpected = []
    attempts = 0
    deny = 0

    def allocate(_, size):
        nonlocal attempts
        attempts += 1
        if attempts == deny:
            return None
        block = c.create_string_buffer(size)
        c.memset(block, 0xA5, size)
        address = c.addressof(block)
        blocks[address] = block
        return address

    def release(_, address):
        if address not in blocks:
            unexpected.append("foreign free")
            return
        released.append((address, not any(blocks[address].raw)))

    def resize(_, address, size):
        unexpected.append("unexpected resize")

    hooks = Allocator(Malloc(allocate), Free(release), Realloc(resize), None)
    assert install(c.byref(hooks)) == 0
    incomplete = Allocator(hooks.malloc_fn, hooks.free_fn, Realloc(), None)
    assert install(c.byref(incomplete)) == -1
    source = (c.c_ubyte * 37)(*range(1, 38))
    # Reject the storage allocation, then the handle allocation after the
    # copy, then allow both. Every path must return the entire backing store
    # zeroed, including any bytes left unused for page alignment.
    for deny in (1, 2, 0):
        attempts = 0
        blocks.clear()
        released.clear()
        handle = Pointer(1)
        rc = copy(source, len(source), c.byref(handle))
        if deny:
            assert rc == -2 and attempts == deny
            assert handle.value == (1 if preview else None)
        else:
            assert rc == 0 and attempts == 2 and handle.value in blocks
            destroy(handle)
        assert not unexpected
        assert sorted(address for address, _ in released) == sorted(blocks)
        if blocks:
            storage = next(iter(blocks))
            assert (storage, True) in released
        assert bytes(source) == bytes(range(1, 38))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("library", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("run with assertions enabled")
    check(args.library, args.preview)
    print("PASS: secure storage wiped and freed on success and allocation failure")
