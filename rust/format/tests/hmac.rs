// SPDX-License-Identifier: AGPL-3.0-or-later
use hmac::{Hmac, HmacReset, KeyInit, Mac, SimpleHmac, SimpleHmacReset};
use sha2::Sha256;
use sha3::Sha3_256;

#[test]
fn patched_hmac_matches_independent_vectors_and_preserves_reset() {
    // Python's hmac with hashlib.sha256/sha3_256, including keys longer
    // than either hash block. Exercise both patched HMAC implementations.
    let vectors = [
        (
            0,
            "86ccacd27d0ca34f8892c9a2c376ce8de049b84f34dfbdbd1633705245fe480e",
            "452c282dccb7b3673267577c1c2752cbf7f5508c21304c501197fe926595d0e3",
        ),
        (
            32,
            "600cfff7be693160c2aba7b4dc1b2f7a26d75da87124d4887b046cd575ce726f",
            "19039b6cdbeb1536b678c9ee28512d45a923397bcc7544d20fe7ce8d5a5f24f4",
        ),
        (
            136,
            "299a65097de5d7d9768034ed17f4de21ea7c1639c274695b77d19e28e6c25c87",
            "f3d0f089f9cd202c517f802f4d06c3cd5adabf7737e898b45d153bf1bb2504a1",
        ),
        (
            200,
            "20ec12768be4f6737f097086b0ef6e7345fa7ee1aec9ec6c438001d83d05843d",
            "e7f55a21339cf8070e01266985fee286f0ca231314dafd48f50c3cdaf4b0ae10",
        ),
    ];
    for (length, sha256, sha3) in vectors {
        let key: Vec<u8> = (0..length).map(|i| i as u8).collect();
        macro_rules! check {
            ($plain:ty, $reset:ty, $expected:expr) => {{
                let expected: Vec<u8> = $expected
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                    .collect();
                let mut plain = <$plain>::new_from_slice(&key).unwrap();
                plain.update(b"ZUPT HMAC ");
                drop(plain.clone());
                plain.update(b"vendor regression");
                assert_eq!(plain.finalize().into_bytes().as_slice(), expected);
                let mut reset = <$reset>::new_from_slice(&key).unwrap();
                reset.update(b"discarded partial input");
                Mac::reset(&mut reset);
                for _ in 0..2 {
                    reset.update(b"ZUPT HMAC vendor regression");
                    assert_eq!(reset.finalize_reset().into_bytes().as_slice(), expected);
                }
            }};
        }
        check!(Hmac<Sha256>, HmacReset<Sha256>, sha256);
        check!(SimpleHmac<Sha3_256>, SimpleHmacReset<Sha3_256>, sha3);
    }
}
