# Argon2id compatibility fixtures

These are disposable test archives. Their public test password is
`argon2 compatibility fixture`; never use it for real archives.
Each contains `member` with exactly `Argon2id compatibility fixture\n`
(the final byte is LF), and a zero-byte `empty` file.

`argon2-modern.zupt` was created by the C ZUPT 5.2.10 sources at
`9323953251a906a6a0c3f62513ef4927f8ce240d`, built with SDK support:

```
zupt c --solid --store --kdf argon2id --pass-file pass modern.zupt member empty
```

The reference used libvuptsdk runtime 2.1.5 (retained library filename
`libvuptsdk.so.2.0.3`; binary SHA-256
`0c40f811cb088bca42116e7c13c63dc73fa6e02f3b22bfc2fefc69213ca5b600`). Its
MODERATE derivation was independently compared to libargon2 20190702:
Argon2id version 19, 262144 KiB, three passes, one lane, 32-byte output.
ZUPT derives its encryption/MAC keys with SHA3-256 and the two 16-byte
`ZUPT-SDK-ENC-KEY` / `ZUPT-SDK-MAC-KEY` labels, as its C adapter specifies.

The two compatibility variants were derived from those same archive bytes:

- `argon2-profile0.zupt`: replace the profile descriptor with zero and recompute
  the ENC_HEADER XXH64 using libxxhash 0.8.4.
- `argon2-legacy.zupt`: remove the profile descriptor; change both envelope
  lengths from 34 to 33; recompute ENC_HEADER XXH64; subtract one from the
  footer INDEX offset and recompute the metadata HMAC-SHA256. Solid member
  offsets are logical and remain unchanged. The C solid footer's unused
  archive-checksum field remains zero.

Both compatibility variants passed verification and byte-for-byte extraction
using SDK-enabled C ZUPT. Rust regression tests cover all three fixtures.

| File | SHA-256 |
| --- | --- |
| argon2-modern.zupt | 43316e86a61b9292a54ed612cac1e2ffb24a4ea7705b692f5816e7768be02664 |
| argon2-legacy.zupt | e16b984a58977b7cc880e5a2b2fcc93b8f76068fa631c990753ed0a9860cb10e |
| argon2-profile0.zupt | b5b84beddf0cf56864726f1b3e944ab1ea96706da30a60a77b24e9792c08296c |

The normal Rust test harness exercises these fixtures without any native SDK.
Set `ZUPT_ARGON2_REFERENCE` to an SDK-enabled C CLI to additionally generate
and compare all flat, solid and dedup layouts with STORE, LZ, LZHP and VaptVupt.
