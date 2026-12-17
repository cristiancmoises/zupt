# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the native vault driver in fresh processes and report safe, numeric metrics."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys


METRICS = {
    "ready_us", "denied_us", "unlock_us", "gallery_us", "gif_us", "webp_us",
    "mp4_us", "webm_us", "lock_us", "tick_p95_us", "tick_max_us",
}
if sys.platform.startswith("linux"):
    METRICS.add("gui_peak_kib")

# These strings must remain absent from normal output, including Qt diagnostics.
PRIVATE = (b"synthetic media", b"rejected credential", b"sample.zupt", b"Aurora.png",
           b"Coral.gif", b"Eclipse.webp", b"Solstice.mp4", b"Arctic.webm",
           b"Lagoon.jpg", b"Sunset.jpg", b"Ocean.png", b"Plum.bmp",
           b"Daybreak.jpg", b"Moss.png", b"Polar.png")


def parse(stdout, stderr):
    if any(marker in channel for channel in (stdout, stderr) for marker in PRIVATE):
        raise ValueError("sensitive fixture data in GUI diagnostics")
    results = {}
    for line in stdout.decode("ascii").splitlines():
        key, _, value = line.partition("=")
        if key not in METRICS or key in results or not value.isdecimal():
            raise ValueError("unexpected GUI metric")
        results[key] = int(value)
    if results.keys() != METRICS or not all(results.values()):
        raise ValueError("missing or empty GUI metric")
    if results["tick_max_us"] < results["tick_p95_us"]:
        raise ValueError("invalid event loop statistics")
    return results


def summarize(samples):
    summary = {}
    for key in sorted(METRICS):
        values = sorted(sample[key] for sample in samples)
        summary[key] = {
            "p50": values[math.ceil(len(values) * 0.5) - 1],
            "p95": values[math.ceil(len(values) * 0.95) - 1],
            "max": values[-1],
        }
    return summary


def violations(summary, limits):
    if not isinstance(limits, dict) or not limits:
        raise ValueError("supply at least one p95 limit")
    if any(k not in METRICS or type(v) is not int or v <= 0 for k, v in limits.items()):
        raise ValueError("invalid p95 limit")
    return sorted(k for k, limit in limits.items() if summary[k]["p95"] > limit)


def check_scratch(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("unexpected file in GUI temporary directory")
    for entry in directory.iterdir():
        check_scratch(entry)


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--limits", type=Path, help="JSON object mapping metric names to p95 ceilings")
    args = parser.parse_args()
    if not 3 <= args.runs <= 50:
        parser.error("runs must be between 3 and 50")
    if not os.environ.get("ZUPT_BIN"):
        parser.error("select the matching CLI with ZUPT_BIN")
    runner = args.runner.resolve(strict=True)
    archive = args.archive.resolve(strict=True)
    cli = Path(os.environ["ZUPT_BIN"]).resolve(strict=True)
    output = args.output.absolute()
    os.umask(0o077)
    output.mkdir(mode=0o700)
    scratch = output / "scratch"
    scratch.mkdir(mode=0o700)
    env = dict(os.environ, ZUPT_BIN=str(cli), ZUPT_DEMO_ARCHIVE=str(archive),
               TMPDIR=str(scratch), TEMP=str(scratch), TMP=str(scratch),
               QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software",
               QT_QPA_PLATFORMTHEME="", QML_DISABLE_DISK_CACHE="1")
    samples = []
    expected = {scratch}
    for i in range(args.runs):
        env["ZUPT_DEMO_OUTPUT"] = str(output / f"run-{i + 1}")
        result = subprocess.run([str(runner)], env=env, cwd=output, capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=110, check=False)
        if result.returncode:
            raise ValueError(f"GUI sample {i + 1} failed with exit {result.returncode}")
        samples.append(parse(result.stdout, result.stderr))
        check_scratch(scratch)
        expected.add(output / f"run-{i + 1}")
        if set(output.iterdir()) != expected:
            raise ValueError("unexpected file in the GUI process working directory")

    report = {
        "schema": 1,
        "platform": sys.platform,
        "renderer": "offscreen/software",
        "runs": args.runs,
        "sha256": {label: digest(path)
                   for label, path in (("runner", runner), ("cli", cli), ("archive", archive))},
        "metrics": summarize(samples),
        "samples": samples,
    }
    failed = []
    if args.limits:
        limits = json.loads(args.limits.read_text(encoding="utf-8"))
        failed = violations(report["metrics"], limits)
        report["limits"] = limits
    report["over_limit"] = failed
    with (output / "metrics.json").open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
    print(json.dumps(report["metrics"], sort_keys=True))
    if failed:
        raise ValueError("p95 exceeded for " + ", ".join(failed))


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired:
        raise SystemExit("GUI benchmark failed: sample timed out") from None
    except (UnicodeError, json.JSONDecodeError):
        raise SystemExit("GUI benchmark failed: invalid report or limits") from None
    except ValueError as exc:
        raise SystemExit("GUI benchmark failed: " + str(exc)) from None
