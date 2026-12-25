// SPDX-License-Identifier: AGPL-3.0-or-later
//! Detect duplicates and file/directory conflicts using Windows ordinal comparison.
use std::{cmp::Ordering, io};

type Compare = fn(&[u16], &[u16]) -> io::Result<Ordering>;

// Group descendants of each directory before sibling names that merely share
// its leading characters. Report whether one path ends at their common prefix.
fn relation(left: &[u16], right: &[u16], compare: Compare) -> io::Result<(Ordering, bool)> {
    let mut left = left.split(|&c| c == 0);
    let mut right = right.split(|&c| c == 0);
    loop {
        match (left.next(), right.next()) {
            (None, None) => return Ok((Ordering::Equal, true)),
            (None, Some(_)) => return Ok((Ordering::Less, true)),
            (Some(_), None) => return Ok((Ordering::Greater, true)),
            (Some(a), Some(b)) => {
                let order = compare(a, b)?;
                if order != Ordering::Equal {
                    return Ok((order, false));
                }
            }
        }
    }
}

pub(super) fn check(keys: &[Vec<u8>], compare: Compare) -> io::Result<()> {
    if keys.len() < 2 {
        return Ok(());
    }
    let mut wide_keys = zeroize::Zeroizing::new(Vec::new());
    wide_keys.try_reserve_exact(keys.len())?;
    for bytes in keys {
        let name =
            std::str::from_utf8(bytes).map_err(|_| crate::invalid("archive path is not UTF-8"))?;
        let mut wide = Vec::new();
        // UTF-16 needs at most one code unit per UTF-8 byte. Reserve once
        // so a growing allocation cannot leave part of a vault name behind.
        wide.try_reserve_exact(bytes.len())?;
        wide.extend(name.encode_utf16());
        wide_keys.push(wide);
    }
    let mut order: Vec<_> = wide_keys.iter().map(Vec::as_slice).collect();
    let mut scratch = order.clone();
    // A fallible merge sort propagates the first operating-system comparison
    // failure. Both pointer arrays are bounded by the index entry limit.
    let mut width = 1;
    while width < order.len() {
        for (source, target) in order.chunks(2 * width).zip(scratch.chunks_mut(2 * width)) {
            let (mut left, mut right) = source.split_at(width.min(source.len()));
            for slot in target {
                let list = if right.is_empty()
                    || (!left.is_empty()
                        && relation(left[0], right[0], compare)?.0 != Ordering::Greater)
                {
                    &mut left
                } else {
                    &mut right
                };
                *slot = list[0];
                *list = &list[1..];
            }
        }
        std::mem::swap(&mut order, &mut scratch);
        width *= 2;
    }
    for adjacent in order.windows(2) {
        if relation(adjacent[0], adjacent[1], compare)?.1 {
            return Err(crate::invalid("conflicting archive paths"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn names(values: &[&str]) -> Vec<Vec<u8>> {
        values
            .iter()
            .map(|value| super::super::path_key(value.as_bytes()))
            .collect()
    }
    fn test_compare(left: &[u16], right: &[u16]) -> io::Result<Ordering> {
        // A fixed test relation for the sorting and prefix algorithm; the
        // production comparator is exercised separately on Windows.
        let fold = |value| if value == 0xe5 { 0xc5 } else { value };
        Ok(left
            .iter()
            .copied()
            .map(fold)
            .cmp(right.iter().copied().map(fold)))
    }
    #[test]
    fn folded_ancestor_stays_adjacent_and_comparison_errors_propagate() -> io::Result<()> {
        assert!(check(&names(&["Å-b", "å/b", "Å"]), test_compare).is_err());
        assert!(check(&names(&["å/x", "Å/x"]), test_compare).is_err());
        check(&names(&["å/y", "Å/x", "Å-b"]), test_compare)?;
        let failure = check(&names(&["a", "b"]), |_, _| {
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_namespace_rejects_duplicate_and_ancestor_collisions() -> io::Result<()> {
        use super::super::{check_member_names, check_restore_member_names};
        assert!(check_member_names(["Å", "å"].into_iter()).is_err());
        assert!(check_restore_member_names(["Å-b", "å/b", "Å"].into_iter()).is_err());
        check_member_names(["Å-b", "Å/b", "å/c"].into_iter())
    }
}
