/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Test the real frame/header parser while counting, rather than performing,
 * password derivations. Unknown recipient envelopes must never reach a KDF. */
#include "zupt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

zupt_error_t read_enc_header(FILE *, zupt_archive_header_t *, zupt_options_t *);
static unsigned derivations;

void zupt_derive_keys(zupt_keyring_t *kr, const char *password,
                      const uint8_t salt[32], const uint8_t nonce[16],
                      uint32_t iterations) {
    (void)kr; (void)password; (void)salt; (void)nonce;
    if (iterations != 1) abort();
    derivations++;
}

#define REJECT_RECIPIENT(name) \
    int name(zupt_keyring_t *kr, const char *key, const uint8_t *data, size_t len) { \
        (void)kr; (void)key; (void)data; (void)len; return -1; \
    }
REJECT_RECIPIENT(zupt_hybrid_decrypt_init)
REJECT_RECIPIENT(zupt_pq_decrypt_init)
REJECT_RECIPIENT(zupt_sdk_hybrid_decrypt_init)
REJECT_RECIPIENT(zupt_pqbox_decrypt_init)
REJECT_RECIPIENT(zupt_sdk_password_decrypt_init)

static int exercise(uint8_t kind, size_t length, zupt_error_t expected,
                    unsigned expected_derivations) {
    uint8_t payload[1617] = {0};
    uint8_t preface[] = {ZUPT_BLOCK_MAGIC_0, ZUPT_BLOCK_MAGIC_1,
                        ZUPT_BLOCK_ENC_HEADER, 0, 0, 0, 0};
    zupt_archive_header_t header = {0};
    zupt_options_t options = {0};
    FILE *stream = tmpfile();
    if (!stream) return 1;
    payload[0] = kind;
    payload[kind == ZUPT_ENC_PBKDF2 ? 49 : 48] = 1;
    header.global_flags = ZUPT_FLAG_ENCRYPTED;
    strcpy(options.password, "synthetic parser fixture");
    zupt_le16_put(preface + 3, ZUPT_CODEC_STORE);
    if (fwrite(preface, 1, sizeof(preface), stream) != sizeof(preface)) abort();
    zupt_write_varint(stream, length);
    zupt_write_varint(stream, length);
    uint8_t checksum[8];
    zupt_le64_put(checksum, zupt_xxh64(payload, length, 0));
    if (fwrite(checksum, 1, sizeof(checksum), stream) != sizeof(checksum) ||
        fwrite(payload, 1, length, stream) != length || fflush(stream) != 0)
        abort();
    derivations = 0;
    zupt_error_t actual = read_enc_header(stream, &header, &options);
    int failed = actual != expected || derivations != expected_derivations;
    if (fclose(stream) != 0) failed = 1;
    if (failed)
        fprintf(stderr, "FAIL: kind=%u length=%zu result=%d derivations=%u\n",
                kind, length, actual, derivations);
    return failed;
}

int main(void) {
    int failed = 0;
    /* Both historical password layouts must remain accepted. Raw salt may
     * start with 7 or 8: its exact 52-byte layout distinguishes it. */
    failed += exercise(7, 52, ZUPT_OK, 1);
    failed += exercise(8, 52, ZUPT_OK, 1);
    failed += exercise(0xa5, 52, ZUPT_OK, 1);
    failed += exercise(ZUPT_ENC_PBKDF2, 53, ZUPT_OK, 1);
    failed += exercise(7, 51, ZUPT_ERR_CORRUPT, 0);
    failed += exercise(7, 53, ZUPT_ERR_CORRUPT, 0);
    failed += exercise(7, 1617, ZUPT_ERR_CORRUPT, 0);
    failed += exercise(8, 1585, ZUPT_ERR_CORRUPT, 0);
    failed += exercise(0xff, 1617, ZUPT_ERR_CORRUPT, 0);
    if (failed) return 1;
    puts("legacy envelope dispatch: 9 passed");
    return 0;
}
