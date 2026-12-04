# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check reporting aliases, streams and advertised Rust capabilities."""

import subprocess
import sys


def main():
    cli = sys.argv[1]
    for aliases, stream in (
        (["help", "--help", "-h"], "stderr"),
        (["version", "--version", "-V"], "stdout"),
    ):
        outputs = []
        for alias in aliases:
            for extra in ([], ["ignored"]):
                result = subprocess.run(
                    [cli, alias, *extra],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                assert result.returncode == 0, (alias, result.stderr)
                output = getattr(result, stream)
                assert output and not getattr(
                    result, "stdout" if stream == "stderr" else "stderr"
                )
                outputs.append(output)
        assert all(output == outputs[0] for output in outputs)
    version = subprocess.check_output([cli, "version"], text=True, timeout=5)
    assert version.startswith("zupt 5.2.10 (Rust)\n")
    assert "Implementation: Rust" in version.splitlines()
    assert "KDF: Argon2id (default)" in version
    assert "Build integrations: libvuptsdk=disabled, libpqvaptvupt=disabled" in version
    caps = dict(
        token.split("=", 1)
        for line in version.splitlines()
        if line.startswith("Capabilities:")
        for token in line.split(":", 1)[1].replace(",", " ").split()
    )
    for name in ("pq-only", "pq-sdk", "pq-box", "argon2id"):
        assert caps[name] == "enabled", caps
    assert caps["vv-level"] == (
        "enabled"
        if sys.platform.startswith("linux") or sys.platform in ("darwin", "win32")
        else "disabled"
    ), caps
    help_text = subprocess.run(
        [cli, "help"], capture_output=True, text=True, timeout=5, check=True
    ).stderr
    for flag in (
        "--pass-file",
        "--pq",
        "--pq-only",
        "--pq-sdk",
        "--pq-box",
        "--allow-legacy-no-ait",
    ):
        assert flag in help_text, flag
    assert "-p, --password [TEXT]" in help_text
    assert "prompt when TEXT is omitted" in help_text
    if sys.platform.startswith("linux") or sys.platform in ("darwin", "win32"):
        for flag in ("--solid", "--dedup", "--comment-file", "--threads", "--kdf"):
            assert flag in help_text, flag
        assert "[-o DIR]" in help_text and "current directory" in help_text
    for args in ([], ["unknown-command"], ["list"], ["test", "--unknown"]):
        result = subprocess.run(
            [cli, *args], capture_output=True, text=True, timeout=5, check=False
        )
        assert result.returncode == 1 and result.stderr, args
    print("PASS: Rust CLI reporting")


if __name__ == "__main__":
    main()
