# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Cristian Cezar Moisés
"""Bounded, deterministic mutation smoke test of the archive readers.

Valid plain, stored, solid, deduplicated and password-protected archives are
mutated by bit flips, byte overwrites, truncation and duplication. Every reader run
must end with a normal exit status: a signal, a timeout or a Rust panic (exit
status 101) fails the test. Rejected input must not leave staging files.

usage: test_mutation_smoke.py ZUPT [ITERATIONS]
"""

import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PANIC_STATUS = 101
TIMEOUT_SECONDS = 30


def run(argv, cwd, check=True):
    result = subprocess.run(
        argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=TIMEOUT_SECONDS, check=False,
    )
    if check and result.returncode != 0:
        raise SystemExit(f"setup command failed ({result.returncode}): {argv}\n"
                         + result.stderr.decode(errors="replace"))
    return result


def mutate(data, rng):
    data = bytearray(data)
    kind = rng.randrange(5)
    if kind == 0:
        for _ in range(rng.randint(1, 8)):
            position = rng.randrange(len(data))
            data[position] ^= 1 << rng.randrange(8)
    elif kind == 1:
        position = rng.randrange(len(data))
        length = rng.randint(1, min(64, len(data) - position))
        data[position:position + length] = bytes(rng.randrange(256) for _ in range(length))
    elif kind == 2:
        data = data[:rng.randrange(len(data))]
    elif kind == 3:
        position = rng.randrange(len(data))
        length = rng.randint(1, min(256, len(data) - position))
        data[position:position] = data[position:position + length]
    else:
        # Large little-endian length or offset fields are the usual targets.
        position = rng.randrange(max(1, len(data) - 8))
        data[position:position + 8] = rng.choice(
            (b"\xff" * 8, b"\x00" * 8, (1 << 63).to_bytes(8, "little"),
             rng.getrandbits(64).to_bytes(8, "little")))
    return bytes(data)


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    zupt = str(Path(argv[1]).resolve(strict=True))
    iterations = int(argv[2]) if len(argv) == 3 else 240
    rng = random.Random(0x5A5054)
    with tempfile.TemporaryDirectory(prefix="zupt-mutation-") as temporary:
        work = Path(temporary)
        inputs = work / "input"
        inputs.mkdir()
        (inputs / "text.txt").write_bytes(b"mutation smoke sample line\n" * 4000)
        (inputs / "random.bin").write_bytes(random.Random(7).randbytes(70000))
        (inputs / "repeat.bin").write_bytes((b"block-" * 11000)[:65536] * 3)
        password = work / "password"
        password.write_text("mutation-smoke-password\n")
        os.chmod(password, 0o600)

        seeds = {
            "plain": ["compress"],
            "store": ["compress", "--store"],
            "solid": ["compress", "--solid"],
            "dedup": ["compress", "--dedup"],
            "password": ["compress", "--pass-file", str(password)],
        }
        archives = {}
        for name, command in seeds.items():
            archive = work / f"{name}.zupt"
            run([zupt, *command, str(archive), "input"], cwd=work)
            extra = ["--pass-file", str(password)] if name == "password" else []
            run([zupt, "test", *extra, str(archive)], cwd=work)
            archives[name] = (archive.read_bytes(), extra)

        failures = []
        names = sorted(archives)
        for iteration in range(iterations):
            name = names[iteration % len(names)]
            original, extra = archives[name]
            mutant = work / "mutant.zupt"
            mutant.write_bytes(mutate(original, rng))
            output = work / "out"
            shutil.rmtree(output, ignore_errors=True)
            output.mkdir()
            for command in (["list", *extra, str(mutant)],
                            ["test", *extra, str(mutant)],
                            ["extract", *extra, "-o", str(output), str(mutant)]):
                try:
                    result = run([zupt, *command], cwd=work, check=False)
                except subprocess.TimeoutExpired:
                    failures.append(f"{name}#{iteration} {command[0]}: timeout")
                    continue
                status = result.returncode
                if status < 0 or status == PANIC_STATUS:
                    failures.append(f"{name}#{iteration} {command[0]}: status {status}")
                    shutil.copy(mutant, work.parent / f"zupt-mutant-{name}-{iteration}.zupt")
                staged = [*output.rglob(".zupt*"), *work.glob(".zupt-*.tmp")]
                if command[0] == "extract" and status != 0 and staged:
                    failures.append(f"{name}#{iteration} extract left staging files {staged}")
        if failures:
            print("\n".join(failures), file=sys.stderr)
            return 1
    print(f"PASS: {iterations} mutated archives, no signal, timeout, panic or staging leftovers")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
