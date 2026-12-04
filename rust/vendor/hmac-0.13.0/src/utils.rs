use digest::{
    Digest,
    block_api::{Block, BlockSizeUser},
};

// Keep HMAC-owned buffers erasable even when the digest's array type does
// not itself implement Zeroize. This leaves the generic digest bounds intact.
#[derive(Clone)]
pub(crate) struct KeyBytes<T: AsMut<[u8]>>(pub(crate) T);

#[cfg(feature = "zeroize")]
impl<T: AsMut<[u8]>> Drop for KeyBytes<T> {
    fn drop(&mut self) {
        digest::zeroize::Zeroize::zeroize(self.0.as_mut());
    }
}

pub(crate) const IPAD: u8 = 0x36;
pub(crate) const OPAD: u8 = 0x5C;

pub(crate) fn get_der_key<D: Digest + BlockSizeUser>(key: &[u8]) -> KeyBytes<Block<D>> {
    let mut der_key = KeyBytes(Block::<D>::default());
    // The key that HMAC processes must be the same as the block size of the
    // underlying hash function. If the provided key is smaller than that,
    // we just pad it with zeros. If its larger, we hash it and then pad it
    // with zeros.
    if key.len() <= der_key.0.len() {
        der_key.0[..key.len()].copy_from_slice(key);
    } else {
        let hash = KeyBytes(D::digest(key));
        // All commonly used hash functions have block size bigger
        // than output hash size, but to be extra rigorous we
        // handle the potential uncommon cases as well.
        // The condition is calculated at compile time, so this
        // branch gets removed from the final binary.
        if hash.0.len() <= der_key.0.len() {
            der_key.0[..hash.0.len()].copy_from_slice(&hash.0);
        } else {
            let n = der_key.0.len();
            der_key.0.copy_from_slice(&hash.0[..n]);
        }
    }
    der_key
}
