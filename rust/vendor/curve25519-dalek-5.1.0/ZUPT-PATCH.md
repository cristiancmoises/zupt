# Jasmin conditional swap

The base package is curve25519-dalek 5.1.0 from crates.io. The local patch
replaces the body of `FieldElement51::conditional_swap` in the serial u64
backend with `zupt_jasmin::fe51_cswap`. X25519's Montgomery ladder swaps its
projective coordinates through that function. On x86-64 Linux it runs the
Jasmin routine `zupt_fe51_cswap` from `jasmin/zupt_x25519_fe.jazz`, whose
safety and constant-time properties the ZUPT Jasmin gate checks; other
targets use its portable mask-based equivalent. Field arithmetic is
unchanged.
