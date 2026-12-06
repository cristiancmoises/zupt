# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the base SDK and experimental field preview ELF contracts."""

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path


def check(library: Path, symbol_map: Path) -> None:
    source = symbol_map.read_bytes()
    # libvuptsdk 76e99e705d9606d3e86e5f8997453f1024aa491e, zuptsdk.map.
    if hashlib.sha256(source).hexdigest() != (
        "e252e99e7453dd7fef04d91122da2a08e175c978ee398cc2c3fbd7fbd804f672"
    ):
        raise ValueError("base ABI map differs from the original independent SDK")
    text = re.sub(r"#.*", "", source.decode("utf-8"))
    expected: set[tuple[str, str]] = set()
    for version, body in re.findall(r"(ZUPTSDK_\d+\.\d+)\s*\{([^}]*)\}", text):
        expected.add((version, "A"))
        for name in re.findall(r"\b(zuptsdk_\w+)\s*;", body):
            expected.add((f"{name}@@{version}", "T"))
    if len(expected) != 60 or sum(kind == "T" for _, kind in expected) != 57:
        raise ValueError(
            "expected the original 57 base exports and three version nodes"
        )
    check_elf(
        library,
        "libvuptsdk-base.so.2",
        expected,
        {
            "ZUPTSDK_1.0": [],
            "ZUPTSDK_1.1": ["ZUPTSDK_1.0"],
            "ZUPTSDK_1.2": ["ZUPTSDK_1.1"],
        },
    )
    print("PASS: base SONAME, 57 versioned exports and original version inheritance")


def check_elf(
    library: Path,
    soname: str,
    expected: set[tuple[str, str]],
    expected_parents: dict[str, list[str]],
) -> None:
    environment = dict(os.environ, LC_ALL="C")
    # nm identifies code and absolute symbols. Some distributions build it
    # without symbol-version display, so read the versioned names from ELF.
    result = subprocess.run(
        ["nm", "-D", "--defined-only", "--format=posix", str(library)],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    )
    classes = {}
    for row in result.stdout.splitlines():
        name, kind = row.split()[:2]
        classes[name.partition("@")[0]] = kind
    symbols = subprocess.run(
        ["readelf", "--dyn-syms", "--wide", str(library)],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    ).stdout
    actual = set()
    for row in symbols.splitlines():
        fields = row.split(maxsplit=7)
        if not fields or not re.fullmatch(r"\d+:", fields[0]):
            continue
        if fields[6] == "UND":
            continue
        kind, binding, visibility, section, name = fields[3:]
        if binding != "GLOBAL" or visibility != "DEFAULT":
            raise ValueError(f"unexpected SDK symbol binding or visibility: {row}")
        if not (
            (section.isdecimal() and kind == "FUNC")
            or (section == "ABS" and kind == "OBJECT")
        ):
            raise ValueError(f"unexpected SDK symbol section or type: {row}")
        actual.add((name, classes[name.partition("@")[0]]))
    if actual != expected:
        raise ValueError(
            f"SDK ABI mismatch: missing={sorted(expected - actual)}, "
            f"unexpected={sorted(actual - expected)}"
        )
    dynamic = subprocess.run(
        ["readelf", "-d", str(library)],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    ).stdout
    if re.findall(r"\(SONAME\).*?\[([^]]+)\]", dynamic) != [soname]:
        raise ValueError(f"expected SONAME {soname}")
    versions = subprocess.run(
        ["readelf", "--version-info", str(library)],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    ).stdout
    parents: dict[str, list[str]] = {}
    current = None
    for line in versions.splitlines():
        definition = re.search(r"Rev:.*Name: (\S+)", line)
        if definition:
            current = definition[1]
            if current.startswith("ZUPTSDK_"):
                if current in parents:
                    raise ValueError("duplicate SDK version definition")
                parents[current] = []
        elif line.startswith("Version needs section"):
            current = None
        parent = re.search(r"Parent \d+: (\S+)", line)
        if parent and current in parents:
            parents[current].append(parent[1])
    if parents != expected_parents:
        raise ValueError(f"SDK version inheritance changed: {parents}")


def check_fields(library: Path) -> None:
    parents = {
        "ZUPTSDK_1.0": [],
        "ZUPTSDK_2.0": ["ZUPTSDK_1.0"],
        "ZUPTSDK_2.1": ["ZUPTSDK_2.0"],
    }
    expected = {(name, "A") for name in parents}
    expected.update(
        {
            ("zuptsdk_free@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_strerror@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_version_string@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_secure_zero@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_set_allocator@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_ctx_create@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_ctx_destroy@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_ctx_set_progress_callback@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_ctx_set_log_callback@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_last_error_detail@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_keypair_generate@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_keypair_save_public@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_keypair_save_private@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_keypair_destroy@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_privkey_load@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_privkey_get_public@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_pubkey_load@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_privkey_destroy@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_pubkey_from_bytes@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_pubkey_to_bytes@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_pubkey_fingerprint@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_pubkey_destroy@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_constant_time_compare@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_version_check@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_secure_buf_create@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_secure_buf_from_data@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_secure_buf_get@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_secure_buf_destroy@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_build_info@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_password_params_create@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_password_params_set_custom@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_password_params_destroy@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_encrypt_password@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_decrypt_password@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_encrypt_pq@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_decrypt_pq@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_inspect_header@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_encrypt_stream_pq@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_decrypt_stream_pq@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_encrypt_file_password@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_decrypt_file_password@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_encrypt_file_pq@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_decrypt_file_pq@@ZUPTSDK_1.0", "T"),
            ("zuptsdk_encrypt_pq_v2@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_decrypt_pq_v2@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_stream_pq_init_encrypt@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_stream_pq_init_decrypt@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_stream_chunk_encrypt@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_stream_chunk_decrypt@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_stream_rekey@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_stream_state_destroy@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_encrypt_pq_fs@@ZUPTSDK_2.0", "T"),
            ("zuptsdk_easy_derive_key@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_random_salt@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_encrypt_field@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_decrypt_field@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_encrypt_password@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_decrypt_password@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_keygen@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_encrypt@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_decrypt@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_encrypt_file@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_easy_decrypt_file@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_metrics_snapshot@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_metrics_reset@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_metrics_render_prometheus@@ZUPTSDK_2.1", "T"),
            ("zuptsdk_set_op_log@@ZUPTSDK_2.1", "T"),
            ("zuptsdk__metrics_record@@ZUPTSDK_2.1", "T"),
        }
    )
    check_elf(library, "libvuptsdk-fields-preview.so.0", expected, parents)
    print("PASS: field preview SONAME, sixty-eight versioned exports and version inheritance")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: test_rust_base_sdk.py LIBRARY SYMBOL_MAP")
    if sys.argv[1] == "--fields":
        check_fields(Path(sys.argv[2]))
    else:
        check(Path(sys.argv[1]), Path(sys.argv[2]))
