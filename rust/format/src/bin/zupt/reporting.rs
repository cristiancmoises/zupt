// SPDX-License-Identifier: AGPL-3.0-or-later
use std::io::{self, Write};

pub(super) fn version(mut out: impl Write) -> io::Result<()> {
    writeln!(out, "zupt {} (Rust migration)", env!("CARGO_PKG_VERSION"))?;
    writeln!(out, "Implementation: Rust; migration incomplete")?;
    writeln!(out, "Format: ZUPT v1.6; codec: VaptVupt (0x0010)")?;
    writeln!(
        out,
        "KDF: Argon2id (default), PBKDF2-SHA256 (600000 iterations)"
    )?;
    writeln!(
        out,
        "Capabilities: pq-only=enabled, pq-sdk=enabled, pq-box=enabled, argon2id=enabled, vv-level={}",
        if cfg!(target_os = "linux") { "enabled" } else { "disabled" }
    )?;
    writeln!(
        out,
        "Build integrations: libvuptsdk=disabled, libpqvaptvupt=disabled"
    )?;
    #[cfg(target_os = "linux")]
    writeln!(
        out,
        "Commands: compress, extract, keygen, info, list, test, help, version, disk, bench"
    )?;
    #[cfg(target_os = "macos")]
    writeln!(out, "Commands: keygen, info, list, test, help, version")?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    writeln!(out, "Commands: info, list, test, help, version")?;
    writeln!(out, "License: AGPL-3.0-or-later")
}

pub(super) fn help(mut out: impl Write) -> io::Result<()> {
    writeln!(out, "zupt {} (Rust migration)", env!("CARGO_PKG_VERSION"))?;
    writeln!(out, "Format: v1.6")?;
    writeln!(out, "Compression: VaptVupt LZ + ANS (default)")?;
    writeln!(
        out,
        "KDF: Argon2id (default)\nAlternative KDF: PBKDF2-SHA256"
    )?;
    writeln!(
        out,
        "License: AGPL-3.0-or-later (ZUPT); GPL-3.0-or-later (VaptVupt codec)"
    )?;
    writeln!(out, "Commercial licensing: sac@securityops.co")?;
    writeln!(out, "Usage:")?;
    writeln!(out, "  zupt info|i ARCHIVE")?;
    writeln!(out, "  zupt list|l [OPTIONS] ARCHIVE")?;
    writeln!(out, "  zupt test|t [OPTIONS] ARCHIVE")?;
    #[cfg(target_os = "linux")]
    writeln!(out, "  zupt compress|c [OPTIONS] ARCHIVE FILE_OR_DIR...\n  zupt extract|x [OPTIONS] [-o DIR] ARCHIVE\n  zupt bench|b [--compare] FILE_OR_DIR...\n  zupt bench --compare\n  zupt disk backup [OPTIONS] ARCHIVE IMAGE_OR_DEVICE\n  zupt disk restore [OPTIONS] ARCHIVE IMAGE_OR_DEVICE")?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    writeln!(
        out,
        "  zupt keygen [--pq-only|--sdk|--box] [--pub -k PRIVATE_KEY] -o NEW_KEY"
    )?;
    #[cfg(target_os = "macos")]
    writeln!(
        out,
        "    Key outputs must be new. SDK and box generation also write NEW_KEY.pub."
    )?;
    writeln!(out, "  zupt help|--help|-h\n  zupt version|--version|-V")?;
    writeln!(out, "\nCredentials (compress/extract/list/test/disk where available; choose one):\n  -p, --password [TEXT]  Password argument; prompt when TEXT is omitted\n  --pass-file FILE     Read password bytes (maximum 255; trim final CR/LF)")?;
    #[cfg(unix)]
    writeln!(out, "  --pass-fd FD         Read password from an open descriptor\n  --password-prompt    Read from terminal stdin with echo disabled")?;
    writeln!(out, "  --pq KEY            Hybrid ML-KEM-768 + X25519 recipient\n  --pq-only KEY       ML-KEM-768 recipient\n  --pq-sdk KEY        SDK v2 compatible recipient\n  --pq-box KEY        PQ sealed box recipient")?;
    writeln!(out, "\nRead options (list/test/extract where available):\n  --allow-legacy-no-ait  Permit legacy archives without an integrity trailer\n  -v, --verbose         Verbose reporting")?;
    #[cfg(target_os = "linux")]
    writeln!(out, "\nCompression options (before ARCHIVE):\n  -s, --store          Store without compression\n  -f, --fast           LZ compression\n  --lzhp              LZHP compression\n  --vv, --vaptvupt     VaptVupt compression\n  -l, --level N        Compression level (clamped to 1..9; default 7)\n  -v, --verbose        Show per-file details\n  -b, --block BYTES    Block size (clamped to 64 KiB..256 MiB)\n  -S, --solid          Solid layout\n  -D, --dedup          Deduplicated layout (solid takes precedence)\n  -y, --force          Replace an existing archive\n  -c, --comment TEXT   Archive comment\n  --comment-file FILE  Read archive comment\n  --kdf argon2id|pbkdf2  Password KDF (default Argon2id)\n  --                  After ARCHIVE, treat remaining inputs literally\n\nCompression/extraction:\n  -t, --threads <N>   Workers for compression and decompression (extract only)\n                      0 selects automatically\n  Extraction defaults to the current directory and never overwrites existing members.\n  New output directories install atomically. When merging into an existing directory,\n  a publication failure can leave already installed members.\n  Recipient encryption uses public keys; reading uses private keys.\n  Key generation never overwrites keys; SDK/box also write NEW_KEY.pub.\n  Password prompts confirm the password when compressing.")?;
    #[cfg(target_os = "linux")]
    writeln!(out, "\nDisk backup reads regular images or Linux block devices and publishes an archive atomically.\n  Restore creates or replaces a single-link regular image, or writes to a block device\n  after checking its capacity and verifying the full archive. A device restore overwrites image-sized data.\n  Backup uses STORE, VaptVupt or LZHP, supports deduplication and uses one thread.\n  The default disk block size is 4 MiB. Password prompts confirm on backup.\n  Restore accepts --allow-legacy-no-ait. Both commands support the credentials above.")?;
    writeln!(
        out,
        "\nThis Rust migration is incomplete; only the commands above are available."
    )
}
