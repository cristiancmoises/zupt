# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the Rust wire-format checks, optionally against the 5.2.10 reference.

Without ZUPT_REFERENCE only the reference-free checks run. `make reference`
installs the pinned 5.2.10 executable for the differential checks.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    cargo = os.environ.get("CARGO") or "cargo"
    reference = os.environ.get("ZUPT_REFERENCE") or None
    if reference is None:
        print("SKIP: differential checks need ZUPT_REFERENCE (see make reference)")
    subprocess.run(
        [
            sys.executable,
            "-B",
            str(root / "rust/format/tests/test_reference_rejection.py"),
        ],
        check=True,
        cwd=root,
    )
    with tempfile.TemporaryDirectory(prefix="zupt-format-") as work:
        target = Path(work) / "target"
        env = {**os.environ, "CARGO_TARGET_DIR": str(target)}
        flags = [
            "--locked",
            "--offline",
            "--jobs",
            "2",
            "--manifest-path",
            "rust/format/Cargo.toml",
        ]
        packages = (
            ["-p", "zupt-format", "-p", "zupt-linux-io"]
            if sys.platform.startswith("linux")
            else []
        )
        subprocess.run(
            [cargo, "test", *flags, *packages], check=True, cwd=root, env=env
        )
        subprocess.run(
            [cargo, "build", *flags, "--release", "--examples", "--bin", "zupt"],
            check=True,
            cwd=root,
            env=env,
        )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/password_native.py",
                    str(
                        target
                        / "release/examples"
                        / (
                            "authenticate_metadata.exe"
                            if os.name == "nt"
                            else "authenticate_metadata"
                        )
                    ),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/password_blocks.py",
                    str(
                        target
                        / "release/examples"
                        / ("decrypt_block.exe" if os.name == "nt" else "decrypt_block")
                    ),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        binary = "inspect.exe" if os.name == "nt" else "inspect"
        reader = (
            target
            / "release/examples"
            / ("read_store.exe" if os.name == "nt" else "read_store")
        )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/store_native.py",
                    str(reader),
                    "--mixed-reader",
                    str(reader.with_name("read_entry" + reader.suffix)),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        cli = target / "release" / ("zupt.exe" if os.name == "nt" else "zupt")
        subprocess.run(
            [sys.executable, "-B", "rust/format/tests/cli_reporting.py", str(cli)],
            check=True,
            cwd=root,
            env=env,
        )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/pq1024_native.py",
                    str(cli),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        argon2_reference = os.environ.get("ZUPT_ARGON2_REFERENCE")
        subprocess.run(
            [
                sys.executable,
                "-B",
                "rust/format/tests/password_argon2.py",
                str(cli),
                *(["--reference", argon2_reference] if argon2_reference else []),
            ],
            check=True,
            cwd=root,
            env=env,
        )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/password_cli.py",
                    str(cli),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/password_dedup.py",
                    str(cli),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        if sys.platform.startswith("linux"):
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(root / "rust/format/tests/bench_cli.py"),
                    str(cli),
                ],
                check=True,
                cwd=root,
                env=env,
            )
            for script in (
                "write_native.py",
                "extract_native.py",
                "password_extract.py",
                "password_write.py",
                "archive_privacy.py",
                "password_sources.py",
                "pq_native.py",
                "disk_images.py",
            ):
                if reference:
                    subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            str(root / "rust/format/tests" / script),
                            str(cli),
                            "--reference",
                            reference,
                        ],
                        check=True,
                        cwd=root,
                        env=env,
                    )
            subprocess.run(
                ["bash", str(root / "tests/test_password_tty_signal.sh"), str(cli)],
                check=True,
                cwd=root,
                env=env,
            )
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/password_terminal_errors.py",
                    str(cli),
                ],
                check=True,
                cwd=root,
                env=env,
            )
        if sys.platform.startswith("linux") and argon2_reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/password_write.py",
                    str(cli),
                    "--reference",
                    argon2_reference,
                    "--kdf",
                    "argon2id",
                ],
                check=True,
                cwd=root,
                env=env,
            )
        for mode, variable in (
            ("sdk", "ZUPT_SDK_REFERENCE"),
            ("box", "ZUPT_PQBOX_REFERENCE"),
        ):
            recipient_reference = os.environ.get(variable)
            if sys.platform.startswith("linux") and recipient_reference:
                subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "rust/format/tests/sdk_recipient.py",
                        str(cli),
                        "--mode",
                        mode,
                        "--reference",
                        recipient_reference,
                    ],
                    check=True,
                    cwd=root,
                    env=env,
                )
        legacy_box_reference = os.environ.get("ZUPT_PQBOX_LEGACY_REFERENCE")
        if sys.platform.startswith("linux") and legacy_box_reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/pqbox_legacy.py",
                    str(cli),
                    "--reference",
                    legacy_box_reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/test_cli_native.py",
                    str(cli),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )
        if reference:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "rust/format/tests/native.py",
                    str(target / "release/examples" / binary),
                    "--lister",
                    str(
                        target
                        / "release/examples"
                        / ("list.exe" if os.name == "nt" else "list")
                    ),
                    "--reference",
                    reference,
                ],
                check=True,
                cwd=root,
                env=env,
            )


if __name__ == "__main__":
    main()
