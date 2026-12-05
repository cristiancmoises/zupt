# SPDX-License-Identifier: AGPL-3.0-or-later
"""Password file/descriptor/prompt compatibility and output-preservation checks."""

import argparse
import fcntl
import os
import pty
import select
import subprocess
import tempfile
import termios
import time
from pathlib import Path

from extract_native import expected_tree, tree_snapshot
from write_native import SENTINEL, executable, succeed


def descriptor_run(binary, root, arguments, password, kind):
    if kind == "stdin":
        return subprocess.run(
            [str(binary), arguments[0], "--pass-fd", "0", *map(str, arguments[1:])],
            cwd=root,
            input=password,
            capture_output=True,
            timeout=20,
            check=False,
        )
    if kind == "file":
        with (root / "password").open("rb") as stream:
            return subprocess.run(
                [
                    str(binary),
                    arguments[0],
                    "--pass-fd",
                    str(stream.fileno()),
                    *map(str, arguments[1:]),
                ],
                cwd=root,
                pass_fds=(stream.fileno(),),
                capture_output=True,
                timeout=20,
                check=False,
            )
    descriptor, writer = os.pipe()
    try:
        os.write(writer, password)
    finally:
        os.close(writer)
    try:
        return subprocess.run(
            [
                str(binary),
                arguments[0],
                "--pass-fd",
                str(descriptor),
                *map(str, arguments[1:]),
            ],
            cwd=root,
            pass_fds=(descriptor,),
            capture_output=True,
            timeout=20,
            check=False,
        )
    finally:
        os.close(descriptor)


def prompt_run(binary, root, arguments, replies, expected):
    master, slave = pty.openpty()
    initial = termios.tcgetattr(slave)
    initial[3] |= termios.ECHONL
    termios.tcsetattr(slave, termios.TCSANOW, initial)
    initial_flags = fcntl.fcntl(slave, fcntl.F_GETFL)
    process = subprocess.Popen(
        [str(binary), arguments[0], "--password-prompt", *map(str, arguments[1:])],
        cwd=root,
        stdin=slave,
        stdout=slave,
        stderr=slave,
    )
    transcript = bytearray()
    try:
        for prompt, reply in replies:
            deadline = time.monotonic() + 10
            while prompt not in transcript:
                if time.monotonic() > deadline or process.poll() is not None:
                    raise AssertionError("password prompt was not reached")
                if select.select([master], [], [], 0.1)[0]:
                    transcript.extend(os.read(master, 4096))
            assert not termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ECHONL)
            os.write(master, reply)
        assert process.wait(timeout=20) == expected
        while select.select([master], [], [], 0)[0]:
            transcript.extend(os.read(master, 4096))
        assert termios.tcgetattr(slave) == initial
        assert fcntl.fcntl(slave, fcntl.F_GETFL) == initial_flags
        for _, reply in replies:
            secret = reply.rstrip(b"\n")
            if secret:
                assert secret not in transcript, "password was echoed"
        return bytes(transcript)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)
        os.close(slave)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", required=True, type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-password-sources-") as tmp:
        root = Path(tmp)
        password = "inherited-café-password".encode()
        line = password + b"\r\nignored second line\n"
        (root / "password").write_bytes(line)
        files = {"ação": bytes(range(256)) * 5, "empty": b""}
        for name, data in files.items():
            (root / name).write_bytes(data)
        for writer, reader, direction in (
            (args.reference, args.binary, "c-rust"),
            (args.binary, args.reference, "rust-c"),
        ):
            for kind in ("stdin", "pipe", "file"):
                label = f"{direction}-{kind}"
                archive = root / f"{label}.zupt"
                result = descriptor_run(
                    writer,
                    root,
                    ["c", "--store", "--kdf", "pbkdf2", archive, *files],
                    line,
                    kind,
                )
                assert result.returncode == 0, result.stderr
                assert archive.read_bytes()[7] == (6 if direction == "c-rust" else 7)
                if direction == "rust-c":
                    for command_name in ("list", "test"):
                        rejected = descriptor_run(
                            reader, root, [command_name, archive], line, kind
                        )
                        assert (
                            rejected.returncode == 1
                            and rejected.stderr
                            and not rejected.stdout
                        )
                    old_output = root / f"old-{label}"
                    rejected = descriptor_run(
                        reader, root, ["x", "-o", old_output, archive], line, kind
                    )
                    assert (
                        rejected.returncode == 1
                        and rejected.stderr
                        and not rejected.stdout
                    )
                    assert not old_output.exists()
                archive_reader = args.binary if direction == "rust-c" else reader
                for command in ("list", "test"):
                    actual = descriptor_run(
                        archive_reader, root, [command, archive], line, kind
                    )
                    assert actual.returncode == 0, actual.stderr
                    expected = succeed(
                        writer, root, command, "--pass-file", "password", archive
                    )
                    assert actual.stdout.strip() == expected.stdout.strip()
                result = descriptor_run(
                    archive_reader, root, ["x", "-o", label, archive], line, kind
                )
                assert result.returncode == 0, result.stderr
                assert tree_snapshot(root / label) == expected_tree(files)

        archive = root / "rust-c-stdin.zupt"
        # Prompt on reads takes one line; creation asks for confirmation.
        for command in ("list", "test"):
            prompt_run(
                args.binary,
                root,
                [command, archive],
                [(b"Password:", password + b"\n")],
                0,
            )
        prompt_run(
            args.binary,
            root,
            ["x", "-o", "prompt-restored", archive],
            [(b"Password:", password + b"\n")],
            0,
        )
        assert tree_snapshot(root / "prompt-restored") == expected_tree(files)
        prompt_run(
            args.binary,
            root,
            ["c", "--store", "--kdf", "pbkdf2", "prompt.zupt", *files],
            [(b"Password:", password + b"\n"), (b"Confirm:", password + b"\n")],
            0,
        )
        rejected = descriptor_run(
            args.reference, root, ["test", "prompt.zupt"], line, "stdin"
        )
        assert rejected.returncode == 1 and rejected.stderr and not rejected.stdout
        succeed(args.binary, root, "test", "--pass-file", "password", "prompt.zupt")
        target = root / "preserve.zupt"
        target.write_bytes(SENTINEL)
        before = tree_snapshot(root, identity=True)
        for replies in (
            [(b"Password:", b"first-secret\n"), (b"Confirm:", b"different-secret\n")],
            [(b"Password:", b"bad\0password\n")],
            [(b"Password:", b"\x04")],
            [(b"Password:", b"first-secret\n"), (b"Confirm:", b"\x04")],
        ):
            prompt_run(args.binary, root, ["c", "--store", target, "ação"], replies, 1)
            assert tree_snapshot(root, identity=True) == before

        for invalid in (b"", b"\n", b"bad\0password\n", b"X" * 256 + b"\n"):
            result = descriptor_run(
                args.binary, root, ["c", target, "ação"], invalid, "pipe"
            )
            assert result.returncode == 1 and result.stderr
            assert tree_snapshot(root, identity=True) == before
        for invalid in ("not-a-number", "-1", "2147483648", "", "999999"):
            result = subprocess.run(
                [str(args.binary), "c", "--pass-fd", invalid, str(target), "ação"],
                cwd=root,
                capture_output=True,
                timeout=5,
                check=False,
            )
            assert result.returncode == 1 and result.stderr
            assert tree_snapshot(root, identity=True) == before
        for path, flags in ((root, os.O_RDONLY), (root / "password", os.O_WRONLY)):
            descriptor = os.open(path, flags)
            try:
                result = subprocess.run(
                    [
                        str(args.binary),
                        "c",
                        "--pass-fd",
                        str(descriptor),
                        str(target),
                        "ação",
                    ],
                    cwd=root,
                    pass_fds=(descriptor,),
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                assert result.returncode == 1 and result.stderr
                assert tree_snapshot(root, identity=True) == before
            finally:
                os.close(descriptor)
        for command in ("c", "list", "test", "x"):
            tail = [str(target), "ação"] if command == "c" else [str(archive)]
            if command == "x":
                tail = ["-o", "failed", *tail]
            for options in (
                ["--password-prompt", "--pass-fd", "0"],
                ["--pass-file", "password", "--password-prompt"],
                ["--password-prompt", "--pq", "missing.key"],
            ):
                result = subprocess.run(
                    [str(args.binary), command, *options, *tail],
                    cwd=root,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                assert result.returncode == 1 and b"Password:" not in result.stderr
                assert tree_snapshot(root, identity=True) == before
        result = subprocess.run(
            [str(args.binary), "test", "--password-prompt", str(archive)],
            cwd=root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
        assert result.returncode == 1 and b"requires a terminal" in result.stderr

        # Opened-handle identity must protect the password itself and hard links.
        (root / "password-alias.zupt").hardlink_to(root / "password")
        before = tree_snapshot(root, identity=True)
        for output in ("password", "password-alias.zupt"):
            result = descriptor_run(
                args.binary, root, ["c", "--force", output, "ação"], line, "file"
            )
            assert result.returncode == 1 and b"credential" in result.stderr
            assert tree_snapshot(root, identity=True) == before
    print(
        "Password transport C recovery, private Rust recovery, old-reader rejection, hidden prompts and preservation passed"
    )


if __name__ == "__main__":
    main()
