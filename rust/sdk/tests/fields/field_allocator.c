/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "zuptsdk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

/* Signatures from the public full SDK zuptsdk_easy.h. */
int zuptsdk_easy_encrypt_field(const uint8_t key[32], const char *plain, char **out);
int zuptsdk_easy_decrypt_field(const uint8_t key[32], const char *encoded, char **out);
int zuptsdk_easy_derive_key(const char *password, const uint8_t salt[16], uint8_t key_out[32]);
int zuptsdk_easy_random_salt(uint8_t out[16]);
int zuptsdk_easy_decrypt(const char *private_path, const uint8_t *blob, size_t len,
                         uint8_t **out, size_t *out_len);
int zuptsdk_easy_encrypt_password(const char *pw, const uint8_t *data, size_t len,
                                  uint8_t **out, size_t *out_len);
int zuptsdk_easy_decrypt_password(const char *pw, const uint8_t *data, size_t len,
                                  uint8_t **out, size_t *out_len);


struct tracker {
    void *live[2];
    unsigned unknown_frees;
    int deny;
};

static void *allocate(void *state, size_t len) {
    struct tracker *t = state;
    if (t->deny) return NULL;
    for (size_t i = 0; i < 2; i++) {
        if (!t->live[i]) return t->live[i] = malloc(len);
    }
    return NULL;
}

static void release(void *state, void *ptr) {
    struct tracker *t = state;
    if (!ptr) return;
    for (size_t i = 0; i < 2; i++) {
        if (t->live[i] == ptr) {
            t->live[i] = NULL;
            free(ptr);
            return;
        }
    }
    t->unknown_frees++;
}

static void *resize(void *state, void *ptr, size_t len) {
    struct tracker *t = state;
    if (!ptr) return allocate(state, len);
    if (!len) { release(state, ptr); return NULL; }
    for (size_t i = 0; i < 2; i++) {
        if (t->live[i] == ptr && !t->deny) {
            void *next = realloc(ptr, len);
            if (next) t->live[i] = next;
            return next;
        }
    }
    return NULL;
}

static int check_recipient_reader_bounds(void) {
    uint8_t marker = 0, *out = &marker;
    size_t out_len = 91;
    if (zuptsdk_easy_decrypt(NULL, &marker, 0, &out, &out_len) != -1 ||
        zuptsdk_easy_decrypt("", &marker, 0, &out, &out_len) != -4 ||
        out != &marker || out_len != 91) return 1;
    const size_t over = 4 + 1408 + (size_t)64 * 1024 * 1024 + 16 + 1;
    uint8_t *input = calloc(over, 1);
    if (!input) return 1;
    input[0] = 0x80;
    input[1] = 5;
    int result = zuptsdk_easy_decrypt("", input, over, &out, &out_len);
    free(input);
    return result != -15 || out != &marker || out_len != 91;
}

static int check_password_blobs(struct tracker *t) {
    const uint8_t plain[] = {0x42, 0, 0xff};
    uint8_t marker, *blob = &marker, *decoded = &marker;
    size_t blob_len = 91, decoded_len = 92;
    if (zuptsdk_easy_encrypt_password("p", NULL, 0, &blob, &blob_len) != -1 ||
        blob != &marker || blob_len != 91) return 1;
    t->deny = 1;
    if (zuptsdk_easy_encrypt_password("synthetic", plain, sizeof plain, &blob, &blob_len) != -2 ||
        blob != &marker || blob_len != 91) return 1;
    t->deny = 0;
    if (zuptsdk_easy_encrypt_password("synthetic", plain, sizeof plain, &blob, &blob_len) != 0 ||
        blob != t->live[0] || blob_len != 128 + sizeof plain) return 1;
    t->deny = 1;
    if (zuptsdk_easy_decrypt_password("synthetic", blob, blob_len, &decoded, &decoded_len) != -2 ||
        decoded != &marker || decoded_len != 92) return 1;
    t->deny = 0;
    if (zuptsdk_easy_decrypt_password("synthetic", blob, blob_len, &decoded, &decoded_len) != 0 ||
        decoded != t->live[1] || decoded_len != sizeof plain || memcmp(decoded, plain, sizeof plain) != 0) return 1;
    zuptsdk_free(decoded);
    zuptsdk_free(blob);
    return t->unknown_frees || t->live[0] || t->live[1];
}

static int check_entropy_failure(void) {
    /* The native Linux entropy reader opens /dev/urandom per call. Deny that
     * open temporarily and verify the public function preserves every byte. */
    struct rlimit saved;
    if (getrlimit(RLIMIT_NOFILE, &saved) != 0) return 1;
    struct rlimit blocked = saved;
    blocked.rlim_cur = 0;
    uint8_t salt[18];
    memset(salt, 0xa5, sizeof salt);
    if (setrlimit(RLIMIT_NOFILE, &blocked) != 0) return 1;
    int result = zuptsdk_easy_random_salt(salt + 1);
    uint8_t marker = 0, *blob = &marker;
    size_t len = 27;
    int blob_result = zuptsdk_easy_encrypt_password("synthetic", &marker, 0, &blob, &len);
    if (setrlimit(RLIMIT_NOFILE, &saved) != 0 || result != -3) return 1;
    if (blob_result != -3 || blob != &marker || len != 27) return 1;
    for (size_t i = 0; i < sizeof salt; i++) if (salt[i] != 0xa5) return 1;
    return 0;
}

static int check_key_setup(void) {
    /* Independent libsodium Argon2id and the historical 2.1.5 SDK agree. */
    const uint8_t expected[32] = {
        0xd0, 0x6b, 0xa9, 0x10, 0xdd, 0xed, 0xe3, 0x4b,
        0x02, 0x72, 0xac, 0xcd, 0xb3, 0xa8, 0x07, 0x8a,
        0x73, 0xc6, 0x68, 0xe0, 0x5a, 0x9b, 0x8f, 0xee,
        0x49, 0x01, 0xd8, 0x64, 0x30, 0x14, 0xce, 0xe9,
    };
    uint8_t key[34], salt[18], second[16];
    memset(key, 0x5a, sizeof key);
    memset(salt, 0xa5, sizeof salt);
    for (size_t i = 0; i < 16; i++) salt[1 + i] = (uint8_t)i;
    if (zuptsdk_easy_derive_key(NULL, salt + 1, key + 1) != -1 ||
        zuptsdk_easy_derive_key("p", NULL, key + 1) != -1 ||
        zuptsdk_easy_derive_key("p", salt + 1, NULL) != -1 ||
        zuptsdk_easy_random_salt(NULL) != -1) return 1;
    for (size_t i = 0; i < sizeof key; i++) if (key[i] != 0x5a) return 1;
    if (zuptsdk_easy_derive_key("field\xff\x80\0ignored", salt + 1, key + 1) != 0 ||
        key[0] != 0x5a || key[33] != 0x5a || memcmp(key + 1, expected, 32) != 0) return 1;
    if (zuptsdk_easy_random_salt(salt + 1) != 0 || zuptsdk_easy_random_salt(second) != 0 ||
        salt[0] != 0xa5 || salt[17] != 0xa5 || memcmp(salt + 1, second, 16) == 0) return 1;
    return 0;
}

int main(void) {
    uint8_t key[32] = {0}, wrong[32] = {1};
    /* The field reader accepts canonical padding. The frozen empty vector
     * ends in kA==; kB== has equivalent bytes but nonzero unused bits. */
    const char alias[] = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXLTUaZc0avlkfItwSacgtkB==";
    char marker, *encoded = &marker, *plain = &marker;
    struct tracker t = {0};
    zuptsdk_allocator_t hooks = { allocate, release, resize, &t };
    if (zuptsdk_set_allocator(&hooks) != 0) return 1;
    if (check_recipient_reader_bounds() != 0 || check_password_blobs(&t) != 0) return 1;
    t.deny = 1;
    if (check_key_setup() != 0 || check_entropy_failure() != 0) return 1;
    if (zuptsdk_easy_encrypt_field(key, "synthetic", &encoded) != -2 || encoded != &marker) return 1;
    t.deny = 0;
    if (zuptsdk_easy_encrypt_field(key, "synthetic", &encoded) != 0 ||
        !encoded || encoded != t.live[0]) return 1;
    t.deny = 1;
    if (zuptsdk_easy_decrypt_field(key, encoded, &plain) != -2 || plain != &marker) return 1;
    t.deny = 0;
    if (zuptsdk_easy_decrypt_field(wrong, encoded, &plain) != -7 || plain != &marker ||
        zuptsdk_easy_decrypt_field(key, alias, &plain) != -4 || plain != &marker ||
        zuptsdk_easy_decrypt_field(key, "AA==", &plain) != -4 || plain != &marker ||
        zuptsdk_easy_decrypt_field(key, encoded, &plain) != 0 ||
        !plain || plain != t.live[1] || strcmp(plain, "synthetic") != 0) return 1;
    zuptsdk_free(plain);
    zuptsdk_free(encoded);
    if (t.live[0] || t.live[1] || t.unknown_frees) return 1;
    puts("PASS: full SDK field key setup, allocator pairing, allocation failure and authenticated outputs");
    return 0;
}
