// SPDX-License-Identifier: AGPL-3.0-or-later
use std::io;
use zeroize::Zeroize;

// Vec::try_reserve may free a populated allocation without wiping it.
// Keep growth geometric up to the largest useful output for this frame.
pub(super) fn reserve_output(out: &mut Vec<u8>, additional: usize, limit: usize) -> io::Result<()> {
    let required = out
        .len()
        .checked_add(additional)
        .ok_or_else(|| crate::invalid("encoded block is too large"))?;
    if required > out.capacity() {
        let capacity = required.max(out.capacity().saturating_mul(2).min(limit));
        let mut next = Vec::new();
        next.try_reserve_exact(capacity)?;
        next.extend_from_slice(out);
        out.zeroize();
        *out = next;
    }
    Ok(())
}
