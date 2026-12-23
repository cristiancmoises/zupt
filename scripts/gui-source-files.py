# SPDX-License-Identifier: AGPL-3.0-or-later
"""List the reviewed, offline Rust GUI build inputs for source packages."""

import argparse
import hashlib
import re
import sys
from pathlib import Path, PurePosixPath

import tomllib

APPLICATION = (
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "src/capabilities.rs",
    "src/desktop.rs",
    "src/discovery.rs",
    "src/job.rs",
    "src/launch.rs",
    "src/lib.rs",
    "src/main.rs",
    "src/manage.rs",
    "src/office.rs",
    "src/office_legacy.rs",
    "src/operations.rs",
    "src/qt_adapter.rs",
    "src/qt_manage.rs",
    "src/qt_platform.rs",
    "src/ui.rs",
    "src/vault.rs",
    "src/vault_media.h",
    "examples/gui_workflows.rs",
    "examples/vault_playback.rs",
    "examples/vault_documents.rs",
    "tests/actions.rs",
    "tests/cli_workflows.rs",
    "tests/legacy.rs",
    "tests/legacy_fixtures.rs",
    "tests/legacy-fixtures.py",
    "tests/manage_cli.rs",
    "tests/office.rs",
    "tests/office_fixtures.rs",
    "tests/office-fixtures.py",
    "tests/qml/tst_workflows.qml",
    "tests/GuiWorkflows.qml",
    "tests/VaultPlayback.qml",
    "tests/VaultDocuments.qml",
    "tests/vault_documents.cpp",
    "tests/document-fixture.py",
    "tests/media-fixture.sh",
    "tests/bench_gui.py",
    "tests/test_bench_gui.py",
    "ui/Main.qml",
    "ui/PathPicker.qml",
    "ui/ZuptButton.qml",
    "ui/ZuptField.qml",
    "ui/Vault.qml",
    "ui/VaultManage.qml",
    "ui/VaultVideo.qml",
)


def regular(root, name):
    path = root / name
    if path.resolve() != path or not path.is_file():
        raise ValueError(f"input must be a regular non-symlink file: {name}")
    return path


def gui_sources(root):
    gui = Path("rust/gui")
    sources = {str(gui / name) for name in APPLICATION}
    sources.update(("gui/assets/zupt-icon.png", "gui/assets/zupt.png", "gui/assets/zupt-wordmark.png"))
    lock = tomllib.loads(regular(root, gui / "Cargo.lock").read_text(encoding="utf-8"))
    dependencies = set()
    for package in lock["package"]:
        name, version = package["name"], package["version"]
        if name == "zupt-gui":
            continue
        key = f"{name}-{version}"
        if not re.fullmatch(
            r"[a-zA-Z0-9_-]+-[0-9]+(?:\.[0-9]+){2}(?:[-+][a-zA-Z0-9.+-]+)?", key
        ):
            raise ValueError(f"invalid locked dependency: {key}")
        dependencies.add(key)
    supplied = set()
    for base in (gui / "vendor", Path("rust/vendor")):
        inventory = base / "SOURCE-SHA256SUMS"
        sources.update((str(inventory), str(base / "UPSTREAM-SHA256SUMS")))
        for line in regular(root, inventory).read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            digest, sep, name = line.partition("  ")
            entry = PurePosixPath(name)
            if (
                not sep
                or not re.fullmatch(r"[a-f0-9]{64}", digest)
                or name != str(entry)
                or not entry.is_relative_to(base)
                or ".." in entry.parts
                or "\\" in name
                or any(char.isspace() for char in name)
            ):
                raise ValueError(f"invalid checksum entry in {inventory}")
            parts = entry.relative_to(base).parts
            if base == gui / "vendor" and parts in (
                ("NOTICE-SOURCES.tsv",),
                ("UPSTREAM-SHA256SUMS",),
            ):
                pass
            elif len(parts) < 2 or parts[0] not in dependencies:
                continue
            elif len(parts) == 2 and parts[1] == "Cargo.toml":
                if parts[0] in supplied:
                    raise ValueError(f"duplicated locked dependency: {parts[0]}")
                supplied.add(parts[0])
            if hashlib.sha256(regular(root, name).read_bytes()).hexdigest() != digest:
                raise ValueError(f"bundled input checksum mismatch: {name}")
            sources.add(name)
    if supplied != dependencies:
        raise ValueError(
            f"missing locked dependency source: {sorted(dependencies - supplied)}"
        )
    for name in sorted(sources):
        regular(root, name)
        yield name


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[1]
    )
    try:
        print("\n".join(gui_sources(parser.parse_args().root.resolve(strict=True))))
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"GUI source package: {error}")
