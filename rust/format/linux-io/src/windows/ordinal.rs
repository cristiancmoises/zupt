// SPDX-License-Identifier: AGPL-3.0-or-later
//! Case-insensitive path component comparisons using the Windows uppercase table.
use std::{cmp::Ordering, io};

#[link(name = "kernel32")]
#[expect(unsafe_code, reason = "Windows ordinal comparison FFI declaration")]
unsafe extern "system" {
    #[link_name = "CompareStringOrdinal"]
    fn compare_string_ordinal(
        left: *const u16,
        left_len: i32,
        right: *const u16,
        right_len: i32,
        ignore_case: i32,
    ) -> i32;
}

pub fn compare(left: &[u16], right: &[u16]) -> io::Result<Ordering> {
    if left.is_empty() || right.is_empty() {
        return Ok(left.len().cmp(&right.len()));
    }
    let length = |s: &[u16]| {
        i32::try_from(s.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path component exceeds Windows comparison limit",
            )
        })
    };
    let left_len = length(left)?;
    let right_len = length(right)?;
    // SAFETY: both UTF-16 slices remain readable for the explicitly bounded call.
    #[expect(
        unsafe_code,
        reason = "compare borrowed UTF-16 components with the Windows namespace rules"
    )]
    match unsafe { compare_string_ordinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) } {
        1 => Ok(Ordering::Less),
        2 => Ok(Ordering::Equal),
        3 => Ok(Ordering::Greater),
        0 => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other(
            "unexpected Windows ordinal comparison result",
        )),
    }
}
