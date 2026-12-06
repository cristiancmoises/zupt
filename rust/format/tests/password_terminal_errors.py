# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fault-inject prompt output and termios failures without using real secrets."""

import argparse
import fcntl
import os
import pty
import select
import shlex
import signal
import subprocess
import tempfile
import termios
from pathlib import Path

from write_native import executable

SHIM = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
int tcsetattr(int fd, int action, const struct termios *attrs) {
    static int (*real_set)(int, int, const struct termios *);
    static int hidden;
    if (!real_set) real_set = dlsym(RTLD_NEXT, "tcsetattr");
    if (!real_set) _exit(120);
    const char *mode = getenv("ZUPT_TERMINAL_FAULT");
    if (fd == 0 && !(attrs->c_lflag & ECHO) &&
        mode && strcmp(mode, "keep_echo") == 0) return 0;
    int result = real_set(fd, action, attrs);
    if (result == 0 && fd == 0) {
        const char *event = getenv("ZUPT_TERMINAL_EVENT");
        char byte = (attrs->c_lflag & ECHO) ? 'R' : 'H';
        if (event && write(atoi(event), &byte, 1) != 1) _exit(121);
        if (hidden && byte == 'R' && mode && strcmp(mode, "restore_error") == 0) {
            errno = EIO;
            return -1;
        }
        hidden = byte == 'H';
    }
    return result;
}
"""


def event(descriptor, expected):
    assert select.select([descriptor], [], [], 5)[0], "terminal transition timed out"
    assert os.read(descriptor, 1) == expected, "unexpected terminal transition"


def check(binary, root, shim, mode):
    master, slave = pty.openpty()
    attributes = termios.tcgetattr(slave)
    flags = fcntl.fcntl(slave, fcntl.F_GETFL)
    event_read, event_write = os.pipe()
    extra = []
    stderr = slave
    stderr_flags = None
    process = None
    read_end = None
    output = root / f"{mode}.zupt"
    try:
        if mode == "readonly":
            stderr = os.open(root / "input", os.O_RDONLY)
            extra.append(stderr)
        elif mode == "full_pipe":
            read_end, stderr = os.pipe()
            extra.extend((read_end, stderr))
            stderr_flags = fcntl.fcntl(stderr, fcntl.F_GETFL)
            os.set_blocking(stderr, False)
            try:
                while True:
                    os.write(stderr, b"x" * 4096)
            except BlockingIOError:
                pass
            os.set_blocking(stderr, True)

        environment = {
            **os.environ,
            "LD_PRELOAD": str(shim),
            "ZUPT_TERMINAL_FAULT": mode,
            "ZUPT_TERMINAL_EVENT": str(event_write),
        }
        previous_action = signal.signal(signal.SIGTERM, signal.SIG_DFL)
        previous_mask = signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
        try:
            process = subprocess.Popen(
                [str(binary), "c", "--password-prompt", str(output), "input"],
                cwd=root,
                stdin=slave,
                stdout=subprocess.DEVNULL,
                stderr=stderr,
                env=environment,
                pass_fds=(event_write,),
            )
        finally:
            signal.signal(signal.SIGTERM, previous_action)
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        if mode in ("restore_error", "full_pipe"):
            event(event_read, b"H")
        if mode == "restore_error":
            process.send_signal(signal.SIGTERM)
            status = process.wait(timeout=5)
            assert status == -signal.SIGTERM, (
                f"expected signal termination, got {status}"
            )
        elif mode == "full_pipe":
            assert read_end is not None
            # Error reporting may wait for its consumer, but terminal state
            # must be restored before the full diagnostics pipe is drained.
            event(event_read, b"R")
            assert termios.tcgetattr(slave) == attributes
            assert fcntl.fcntl(stderr, fcntl.F_GETFL) == stderr_flags
            while select.select([read_end], [], [], 0)[0]:
                os.read(read_end, 65536)
            assert process.wait(timeout=5) == 1
        else:
            assert process.wait(timeout=5) == 1
        assert termios.tcgetattr(slave) == attributes
        assert fcntl.fcntl(slave, fcntl.F_GETFL) == flags
        assert not output.exists()
        if mode == "keep_echo":
            transcript = bytearray()
            while select.select([master], [], [], 0)[0]:
                transcript.extend(os.read(master, 4096))
            assert b"Password:" not in transcript, "prompt displayed with echo enabled"
        print(f"Terminal {mode} fails closed and restores state: PASS")
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        # Restore the synthetic PTY even when exercising an unfixed candidate.
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        fcntl.fcntl(slave, fcntl.F_SETFL, flags)
        if stderr_flags is not None:
            fcntl.fcntl(stderr, fcntl.F_SETFL, stderr_flags)
        for descriptor in (master, slave, event_read, event_write, *extra):
            os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument(
        "--case", choices=("readonly", "full_pipe", "restore_error", "keep_echo")
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-terminal-errors-") as temporary:
        root = Path(temporary)
        (root / "input").write_bytes(b"terminal failure regression\n")
        (root / "shim.c").write_text(SHIM)
        shim = root / "shim.so"
        subprocess.run(
            [
                *shlex.split(os.environ.get("CC", "cc")),
                "-shared",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                str(root / "shim.c"),
                "-o",
                str(shim),
                "-ldl",
            ],
            check=True,
        )
        for mode in (
            [args.case]
            if args.case
            else ("readonly", "full_pipe", "restore_error", "keep_echo")
        ):
            check(args.binary, root, shim, mode)


if __name__ == "__main__":
    main()
