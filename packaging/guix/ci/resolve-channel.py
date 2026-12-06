# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bound authenticated channel retrieval on the hosted Linux runner."""

import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

GIB = 1024**3


def resolve(
    command: list[str],
    paths: dict[Path, int],
    budget: int,
    seconds: float,
) -> int:
    filesystems: dict[int, tuple[Path, int, int]] = {}
    for path, reserve in paths.items():
        device = path.stat().st_dev
        free = shutil.disk_usage(path).free
        if free < reserve + budget:
            raise RuntimeError(
                f"insufficient free space for channel checkout on {path}"
            )
        if device not in filesystems or reserve > filesystems[device][2]:
            filesystems[device] = (path, free, reserve)

    deadline = time.monotonic() + seconds
    with subprocess.Popen(command, start_new_session=True) as child:
        try:
            while True:
                consumed = 0
                for path, initial, reserve in filesystems.values():
                    current = shutil.disk_usage(path).free
                    if current < reserve:
                        raise RuntimeError(
                            f"channel checkout reached the reserve on {path}"
                        )
                    consumed += max(0, initial - current)
                if consumed > budget:
                    raise RuntimeError("channel checkout exceeded its disk budget")
                # Leave the leader unreaped until group cleanup. Its PID cannot
                # be reused while a Git child or helper is still in the group.
                finished = os.waitid(
                    os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("channel checkout exceeded its time budget")
                if finished:
                    break
                time.sleep(min(1.0, remaining))
        finally:
            os.killpg(child.pid, signal.SIGKILL)
        return child.wait()


if __name__ == "__main__":

    def interrupted(signum: int, _frame: object) -> None:
        raise InterruptedError(f"channel checkout interrupted by signal {signum}")

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    try:
        status = resolve(
            [sys.argv[1], "repl", "-q", "--", sys.argv[2]],
            {
                Path("/gnu/store"): 10 * GIB,
                Path("/tmp"): 2 * GIB,
                Path(os.environ["XDG_CACHE_HOME"]): 2 * GIB,
            },
            2 * GIB,
            1800,
        )
    except (OSError, RuntimeError) as error:
        sys.exit(str(error))
    sys.exit(status if status >= 0 else 128 - status)
