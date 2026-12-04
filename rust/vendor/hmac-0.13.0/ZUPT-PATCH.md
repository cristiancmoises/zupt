# HMAC pad and intermediate clearing

The base package is RustCrypto hmac 0.13.0 from crates.io. With its existing
zeroize feature, the local patch clears owned normalized keys and pads,
including the retained pads in SimpleHmac and SimpleHmacReset. It also
clears the digest of an oversized key and the intermediate inner digest on
both the generic and simple HMAC paths. The private buffer wrapper wipes
the underlying byte slice to preserve the upstream generic digest bounds.
The upstream package SHA-256 remains in the vendor checksum inventory;
file SHA-256 values describe this local source.
