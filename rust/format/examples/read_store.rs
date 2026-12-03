// SPDX-License-Identifier: AGPL-3.0-or-later
//! Print one verified member with a 256 MiB output limit.
#![forbid(unsafe_code)]
mod common;

fn main() -> std::io::Result<()> {
    common::print_member(
        "usage: read_store ARCHIVE MEMBER",
        zupt_format::store::read_store_entry,
    )
}
