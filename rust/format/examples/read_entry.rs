// SPDX-License-Identifier: AGPL-3.0-or-later
//! Print one verified member with a 256 MiB output limit.
#![forbid(unsafe_code)]
mod common;

fn main() -> std::io::Result<()> {
    common::print_member("usage: read_entry ARCHIVE MEMBER", zupt_format::read_entry)
}
