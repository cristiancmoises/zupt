# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise benchmark command contracts without asserting machine-specific speeds."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: Path(p).resolve(strict=True))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-bench-check-") as temporary:
        root = Path(temporary)
        scratch = root / "temp's space"
        scratch.mkdir()
        payload = root / "payload"
        payload.write_bytes(b"benchmark contract\n" * 128)
        empty = root / "empty"
        empty.write_bytes(b"")
        environment = dict(os.environ, TMPDIR=str(scratch), PATH="")

        def run(*arguments, success=True):
            result = subprocess.run(
                [args.binary, *arguments],
                cwd=root,
                env=environment,
                capture_output=True,
                timeout=90,
                check=False,
            )
            assert (result.returncode == 0) == success, (arguments, result)
            assert result.stdout == b"", result.stdout
            assert list(scratch.iterdir()) == [], list(scratch.iterdir())
            return result.stderr.decode()

        text = run("bench", "payload", "empty")
        assert "Benchmarking 2 file(s)" in text, text
        assert re.findall(r"^  ([1-9])\s+\S.*MB/s$", text, re.MULTILINE) == list(
            "123456789"
        ), text
        for alias in ("bench", "b"):
            text = run(alias, "--compare", "payload")
            assert "Codec Comparison" in text, text
            for label in (
                "VaptVupt UF",
                "VaptVupt BAL",
                "VaptVupt EXT",
                "ZUPT-LZHP",
                "ZUPT-LZ",
            ):
                assert re.search(
                    rf"^  {label}\s+.*MB/s.*MB/s.*:1$", text, re.MULTILINE
                ), text
            assert "FAILED" not in text, text
        text = run("b", "empty")
        assert "NaN" not in text and "inf" not in text, text
        run("bench", success=False)
        run("bench", "missing", success=False)
        run("bench", "--unknown", success=False)
        text = run("bench", "--compare")
        assert "4 file(s)" in text and "FAILED" not in text, text
        tools = root / "tools"
        tools.mkdir()
        gzip = tools / "gzip"
        gzip.write_text(
            f"#!{sys.executable}\n"
            "import gzip, sys\n"
            "assert sys.argv[1:] in (['-6', '-c'], ['-d', '-c'])\n"
            "data = sys.stdin.buffer.read()\n"
            "sys.stdout.buffer.write(gzip.decompress(data) if '-d' in sys.argv else gzip.compress(data))\n"
        )
        gzip.chmod(0o700)
        environment["PATH"] = str(tools)
        text = run("bench", "--compare", "payload")
        assert re.search(r"^  gzip -6\s+.*MB/s.*MB/s.*:1$", text, re.MULTILINE), text
        gzip.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "sys.stdin.buffer.read()\n"
            "sys.stdout.buffer.write(b'corrupt')\n"
        )
        text = run("bench", "--compare", "payload", success=False)
        assert re.search(r"^  gzip -6\s+FAILED", text, re.MULTILINE), text
        gzip.write_text(f"#!{sys.executable}\nraise SystemExit(17)\n")
        text = run("bench", "--compare", "payload", success=False)
        assert re.search(r"^  gzip -6\s+FAILED", text, re.MULTILINE), text
        assert payload.read_bytes() == b"benchmark contract\n" * 128
    print("benchmark CLI: levels, aliases, comparisons, corpus, errors, cleanup passed")


if __name__ == "__main__":
    main()
