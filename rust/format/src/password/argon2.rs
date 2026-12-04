// SPDX-License-Identifier: AGPL-3.0-or-later
// Argon2id profile and domain separation match src/zupt_crypto_sdk.c and
// libvuptsdk's MODERATE preset (256 MiB, three passes, one lane).
use super::KdfLimits;
use crate::invalid;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use std::io;
use zeroize::Zeroizing;

const MEMORY_KIB: u32 = 262_144;
const PASSES: u32 = 3;

pub(super) fn derive(
    password: &[u8],
    salt: &[u8],
    limits: KdfLimits,
) -> io::Result<Zeroizing<[u8; 64]>> {
    if limits.argon2_memory_kib < MEMORY_KIB || limits.argon2_iterations < PASSES {
        return Err(invalid("Argon2id profile exceeds caller's KDF limits"));
    }
    let seed = derive_seed(password, salt)?;
    Ok(super::sdk_archive_keys(&seed))
}

pub(crate) fn derive_seed(password: &[u8], salt: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    derive_with_costs(password, salt, MEMORY_KIB, PASSES, 1)
}

// Callers validate their protocol-specific cost bounds before allocating the workspace.
pub(crate) fn derive_with_costs(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
    lanes: u32,
) -> io::Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(memory_kib, passes, lanes, Some(32))
        .map_err(|_| invalid("invalid Argon2id profile"))?;
    // The crate's allocating convenience API does not wipe its workspace.
    // Own it explicitly so both success and error paths wipe before release.
    let mut memory = Zeroizing::new(Vec::new());
    memory.try_reserve_exact(params.block_count())?;
    memory.resize_with(params.block_count(), Block::default);
    let mut seed = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, seed.as_mut(), memory.as_mut_slice())
        .map_err(|_| invalid("Argon2id derivation failed"))?;
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_dependency_matches_rfc_9106_argon2id_vector() {
        // RFC 9106 section 5.3; also retained in the upstream crate's KATs.
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[4; 12]).unwrap())
            .build()
            .unwrap();
        let kdf =
            Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut memory = Zeroizing::new(vec![Block::default(); 32]);
        let mut output = Zeroizing::new([0; 32]);
        kdf.hash_password_into_with_memory(
            &[1; 32],
            &[2; 16],
            output.as_mut(),
            memory.as_mut_slice(),
        )
        .unwrap();
        assert_eq!(
            *output,
            [
                0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
                0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
                0x6b, 0x01, 0xe6, 0x59,
            ]
        );
    }

    #[test]
    fn rejects_insufficient_budgets_before_allocating() {
        for (memory, iterations) in [(0, 0), (MEMORY_KIB - 1, PASSES), (MEMORY_KIB, PASSES - 1)] {
            let limits = KdfLimits {
                argon2_memory_kib: memory,
                argon2_iterations: iterations,
                ..KdfLimits::STANDARD
            };
            assert_eq!(
                derive(b"fixture", &[0; 16], limits)
                    .unwrap_err()
                    .to_string(),
                "Argon2id profile exceeds caller's KDF limits"
            );
        }
    }
}
