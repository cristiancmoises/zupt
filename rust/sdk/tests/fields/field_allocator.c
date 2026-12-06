/* SPDX-License-Identifier: AGPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "zuptsdk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

/* Signatures from the public full SDK zuptsdk_easy.h. */
int zuptsdk_easy_encrypt_field(const uint8_t key[32], const char *plain, char **out);
int zuptsdk_easy_decrypt_field(const uint8_t key[32], const char *encoded, char **out);
int zuptsdk_easy_derive_key(const char *password, const uint8_t salt[16], uint8_t key_out[32]);
int zuptsdk_easy_random_salt(uint8_t out[16]);
int zuptsdk_easy_keygen(const char *public_path, const char *private_path);
int zuptsdk_easy_encrypt(const char *public_path, const uint8_t *plain, size_t len,
                         uint8_t **out, size_t *out_len);
int zuptsdk_easy_decrypt(const char *private_path, const uint8_t *blob, size_t len,
                         uint8_t **out, size_t *out_len);
int zuptsdk_easy_encrypt_password(const char *pw, const uint8_t *data, size_t len,
                                  uint8_t **out, size_t *out_len);
int zuptsdk_easy_decrypt_password(const char *pw, const uint8_t *data, size_t len,
                                  uint8_t **out, size_t *out_len);


typedef void (*easy_progress)(uint64_t done, uint64_t total, void *state);
int zuptsdk_easy_encrypt_file(const char *key, const char *input, const char *output,
                              easy_progress callback, void *state);
int zuptsdk_easy_decrypt_file(const char *key, const char *input, const char *output,
                              easy_progress callback, void *state);

int zuptsdk_pubkey_from_bytes(const uint8_t *data, size_t len, zuptsdk_pubkey_t **out);
int zuptsdk_pubkey_to_bytes(const zuptsdk_pubkey_t *pk, uint8_t *out, size_t cap, size_t *len);
int zuptsdk_pubkey_fingerprint(const zuptsdk_pubkey_t *pk, uint8_t *digest);
int zuptsdk_constant_time_compare(const void *a, const void *b, size_t n);

/* Signatures recovered from the 2.0.3 runtime's DWARF types. */
typedef struct { uint32_t memory_kib, iterations, lanes; } password_params_t;
int zuptsdk_password_params_create(int preset, password_params_t **out);
int zuptsdk_password_params_set_custom(password_params_t *p, uint32_t m, uint32_t t, uint32_t l);
void zuptsdk_password_params_destroy(password_params_t *p);
const char *zuptsdk_build_info(void);

/* Signatures from the public full SDK zuptsdk_metrics.h. */
typedef struct { uint64_t v[14]; } metrics_t;
typedef void (*op_log_fn)(const char *op, int rc, size_t bytes, uint64_t ns, void *state);
void zuptsdk_metrics_snapshot(metrics_t *out);
void zuptsdk_metrics_reset(void);
int zuptsdk_metrics_render_prometheus(char *buf, size_t size);
void zuptsdk_set_op_log(op_log_fn cb, void *state);
void zuptsdk__metrics_record(const char *op, int rc, size_t bytes, uint64_t ns);

struct events { unsigned count; uint64_t done[2], total[2]; };

static void progress(uint64_t done, uint64_t total, void *opaque) {
    struct events *events = opaque;
    if (events->count < 2) {
        events->done[events->count] = done;
        events->total[events->count] = total;
    }
    events->count++;
}

static int check_files(const char *dir, const char *pub, const char *priv) {
    char in[128], blob[128], out[128];
    snprintf(in, sizeof in, "%s/in", dir);
    snprintf(blob, sizeof blob, "%s/blob", dir);
    snprintf(out, sizeof out, "%s/out", dir);
    const unsigned char bytes[] = {0, 0xff, 1};
    struct events e = {0}, d = {0};
    int failed = 1;
    FILE *f = fopen(in, "wb");
    if (!f) return 1;
    size_t written = fwrite(bytes, 1, sizeof bytes, f);
    if (fclose(f) != 0 || written != sizeof bytes) goto done;
    if (zuptsdk_easy_encrypt_file(pub, in, NULL, progress, &e) != -1 || e.count ||
        zuptsdk_easy_encrypt_file(pub, in, blob, progress, &e) || e.count != 2 ||
        e.done[0] || e.total[0] != 3 || e.done[1] != 3 || e.total[1] != 3 ||
        zuptsdk_easy_decrypt_file(priv, blob, out, progress, &d) || d.count != 2 ||
        d.done[0] || d.total[0] != 1704 || d.done[1] != 3 || d.total[1] != 3 ||
        zuptsdk_easy_encrypt_file(pub, in, out, NULL, NULL) != -3) goto done;
    f = fopen(out, "rb");
    if (f) {
        unsigned char recovered[4];
        failed = fread(recovered, 1, sizeof recovered, f) != sizeof bytes ||
                 memcmp(recovered, bytes, sizeof bytes);
        if (fclose(f)) failed = 1;
    }
done:
    unlink(in);
    unlink(blob);
    unlink(out);
    return failed;
}

struct tracker {
    void *live[2];
    size_t sizes[2];
    int check_wipe;
    unsigned unwiped;
    unsigned unknown_frees;
    int deny;
    int reenter;
    unsigned reentries;
};

static void *allocate(void *state, size_t len) {
    struct tracker *t = state;
    if (t->deny) return NULL;
    if (t->reenter) {
        zuptsdk_ctx_t *nested = NULL;
        t->reenter = 0;
        if (zuptsdk_ctx_create(NULL) != -1 ||
            !strstr(zuptsdk_last_error_detail(), "[Invalid argument]") ||
            zuptsdk_ctx_create(&nested) || !nested) return NULL;
        zuptsdk_ctx_destroy(nested);
        t->reentries++;
    }
    for (size_t i = 0; i < 2; i++) {
        if (!t->live[i]) {
            t->sizes[i] = len;
            void *p = malloc(len);
            if (p) memset(p, 0xa5, len);
            return t->live[i] = p;
        }
    }
    return NULL;
}

static void release(void *state, void *ptr) {
    struct tracker *t = state;
    if (!ptr) return;
    for (size_t i = 0; i < 2; i++) {
        if (t->live[i] == ptr) {
            if (t->check_wipe) {
                const unsigned char *bytes = ptr;
                for (size_t n = 0; n < t->sizes[i]; n++) if (bytes[n]) t->unwiped++;
            }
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
            if (next) { t->live[i] = next; t->sizes[i] = len; }
            return next;
        }
    }
    return NULL;
}

static int check_serialized_public(struct tracker *t) {
    const uint8_t expected[32] = {
        0xd7,0x8a,0xed,0x03,0x88,0x52,0xde,0x75,0x4b,0x2f,0xc7,0x47,0xd8,0xd4,0x45,0xa0,
        0x2a,0xa7,0x0a,0xa8,0x4a,0x5f,0x51,0x34,0xf6,0xf2,0xf7,0x81,0xc4,0x83,0xcf,0xab
    };
    uint8_t raw[1216], out[1218], digest[34];
    for (size_t i = 0; i < sizeof raw; i++) raw[i] = (uint8_t)(13*i+17);
    memset(out, 0xac, sizeof out);
    memset(digest, 0xdd, sizeof digest);
    zuptsdk_pubkey_t *marker = (void *)raw, *pk = marker;
    size_t len = 778;
    t->deny = 1;
    if (zuptsdk_pubkey_from_bytes(raw, 1215, &pk) != -6 || pk != marker ||
        zuptsdk_pubkey_from_bytes(raw, sizeof raw, &pk) != -2 || pk != marker) return 1;
    t->deny = 0;
    if (zuptsdk_pubkey_from_bytes(raw, sizeof raw, &pk) || (void *)pk != t->live[0]) return 1;
    t->deny = 1;
    if (zuptsdk_pubkey_to_bytes(pk, NULL, 0, &len) != -1 || len != 778 ||
        zuptsdk_pubkey_to_bytes(pk, out+1, 1215, &len) != -10 || len != 1216 ||
        out[1] != 0xac || out[1215] != 0xac ||
        zuptsdk_pubkey_to_bytes(pk, out+1, sizeof raw, &len) || len != 1216 ||
        out[0] != 0xac || out[1217] != 0xac || memcmp(raw, out+1, sizeof raw) ||
        zuptsdk_pubkey_fingerprint(pk, digest+1) || digest[0] != 0xdd ||
        digest[33] != 0xdd || memcmp(digest+1, expected, 32) ||
        zuptsdk_constant_time_compare(NULL, NULL, 0) ||
        zuptsdk_constant_time_compare(raw, out+1, 1216)) return 1;
    raw[1215] ^= 1;
    if (zuptsdk_constant_time_compare(raw, out+1, 1216) != 1 ||
        zuptsdk_constant_time_compare(NULL, raw, 1) != 1) return 1;
    t->check_wipe = 1;
    zuptsdk_pubkey_destroy(pk);
    t->check_wipe = 0;
    zuptsdk_pubkey_destroy(NULL);
    t->deny = 0;
    return t->live[0] || t->live[1] || t->unknown_frees || t->unwiped;
}

static int check_key_lifecycle(struct tracker *t) {
    char dir[] = "/tmp/zupt-lifecycle-XXXXXX";
    char pub[80], priv[80];
    unsigned char raw[1216], fp[32];
    memset(raw, 0x3c, sizeof raw);
    memset(fp, 0x51, sizeof fp);
    size_t len = 47;
    int bad = 1;
    zuptsdk_keypair_t *kp = NULL;
    zuptsdk_pubkey_t *pk = NULL;
    zuptsdk_privkey_t *sk = NULL;
    if (!mkdtemp(dir)) return 1;
    snprintf(pub, sizeof pub, "%s/one.pub", dir);
    snprintf(priv, sizeof priv, "%s/one.key", dir);
    if (zuptsdk_keypair_generate(NULL, &kp) || !kp ||
        zuptsdk_keypair_save_private(kp, priv) || zuptsdk_keypair_save_public(kp, pub) ||
        zuptsdk_keypair_save_private(kp, priv) != -3 ||
        zuptsdk_keypair_save_public(kp, priv) != -3) goto done;
    struct stat a, b;
    if (stat(pub, &a) || stat(priv, &b) || a.st_size != 1616 || b.st_size != 4816 ||
        (a.st_mode & 0777) != 0644 || (b.st_mode & 0777) != 0600) goto done;
    t->check_wipe = 1;
    zuptsdk_keypair_destroy(kp);
    kp = NULL;
    if (zuptsdk_privkey_load(priv, &sk) || !sk ||
        zuptsdk_privkey_get_public(sk, &pk) || !pk ||
        zuptsdk_pubkey_to_bytes(pk, raw, sizeof raw, &len) != -13 ||
        raw[0] != 0x3c || len != 47 ||
        zuptsdk_pubkey_fingerprint(pk, fp) != -13 || fp[0] != 0x51) goto done;
    zuptsdk_pubkey_destroy(pk); pk = NULL;
    zuptsdk_privkey_destroy(sk); sk = NULL;
    if (zuptsdk_pubkey_load(priv, &pk) || !pk) goto done;
    zuptsdk_pubkey_destroy(pk); pk = NULL;
    if (zuptsdk_pubkey_load(pub, &pk) || !pk) goto done;
    zuptsdk_pubkey_t *saved = pk;
    if (zuptsdk_pubkey_load(NULL, &pk) != -1 || pk != saved) goto done;
    t->deny = 1;
    if (zuptsdk_pubkey_load(pub, &pk) != -2 || pk != saved) goto done;
    bad = t->unwiped != 0;
done:
    t->deny = 0;
    zuptsdk_keypair_destroy(kp);
    zuptsdk_pubkey_destroy(pk);
    zuptsdk_privkey_destroy(sk);
    t->check_wipe = 0;
    unlink(pub); unlink(priv); rmdir(dir);
    return bad || t->unwiped || t->unknown_frees || t->live[0] || t->live[1];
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

static int check_native_recipient(struct tracker *t) {
    char dir[] = "/tmp/zupt-sdk-fields-XXXXXX";
    char public_path[sizeof dir + 8], private_path[sizeof dir + 8];
    uint8_t input[] = {0, 0xff, 0x42}, marker = 0;
    uint8_t *blob = &marker, *plain = &marker;
    size_t blob_len = 91, plain_len = 92;
    struct stat info;
    if (!mkdtemp(dir)) return 1;
    snprintf(public_path, sizeof public_path, "%s/public", dir);
    snprintf(private_path, sizeof private_path, "%s/private", dir);
    int bad = 1;
    if (zuptsdk_easy_keygen(public_path, public_path) != -1 ||
        access(public_path, F_OK) == 0 ||
        zuptsdk_easy_keygen(public_path, private_path) != 0 ||
        zuptsdk_easy_keygen(public_path, NULL) != -1 ||
        zuptsdk_easy_keygen(public_path, private_path) == 0 ||
        stat(private_path, &info) != 0 || (info.st_mode & 0077) || info.st_size != 4816 ||
        stat(public_path, &info) != 0 || info.st_size != 1616) goto done;
    t->deny = 1;
    if (check_files(dir, public_path, private_path)) goto done;
    if (zuptsdk_easy_encrypt(private_path, input, sizeof input, &blob, &blob_len) != -6 ||
        zuptsdk_easy_encrypt(public_path, input, sizeof input, &blob, &blob_len) != -2 ||
        blob != &marker || blob_len != 91) goto done;
    t->deny = 0;
    if (zuptsdk_easy_encrypt(public_path, input, sizeof input, &blob, &blob_len) != 0 ||
        blob != t->live[0] || blob_len != 1701 + sizeof input) goto done;
    t->deny = 1;
    blob[blob_len - 1] ^= 1;
    if (zuptsdk_easy_decrypt(private_path, blob, blob_len, &plain, &plain_len) != -7 ||
        plain != &marker || plain_len != 92) goto done;
    blob[blob_len - 1] ^= 1;
    if (zuptsdk_easy_decrypt(public_path, blob, blob_len, &plain, &plain_len) != -6 ||
        zuptsdk_easy_decrypt(private_path, blob, blob_len, &plain, &plain_len) != -2 ||
        plain != &marker || plain_len != 92) goto done;
    t->deny = 0;
    if (zuptsdk_easy_decrypt(private_path, blob, blob_len, &plain, &plain_len) != 0 ||
        plain != t->live[1] || plain_len != sizeof input ||
        memcmp(plain, input, sizeof input) != 0) goto done;
    zuptsdk_free(plain);
    zuptsdk_free(blob);
    bad = t->unknown_frees || t->live[0] || t->live[1];
done:
    t->deny = 0;
    unlink(private_path);
    unlink(public_path);
    rmdir(dir);
    return bad;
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
    zuptsdk_keypair_t *marker_pair = (void *)&marker, *pair = marker_pair;
    int generation = zuptsdk_keypair_generate(NULL, &pair);
    if (setrlimit(RLIMIT_NOFILE, &saved) != 0 || result != -3) return 1;
    if (blob_result != -3 || blob != &marker || len != 27) return 1;
    if (generation != -18 || pair != marker_pair) return 1;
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

/* Called first on this thread, after installing the allocator. */
static int check_context(struct tracker *t) {
    zuptsdk_ctx_t *ctx = NULL;
    zuptsdk_keypair_t *pair = NULL;
    const char *detail = zuptsdk_last_error_detail();
    if (!detail || *detail || zuptsdk_ctx_create(NULL) != -1 ||
        !strstr(zuptsdk_last_error_detail(), "[Invalid argument]")) return 1;
    zuptsdk_ctx_destroy(NULL);
    t->check_wipe = 1;
    t->reenter = 1;
    if (zuptsdk_ctx_create(&ctx) || !ctx || ctx != t->live[0] ||
        !strstr(zuptsdk_last_error_detail(), "[Invalid argument]")) return 1;
    zuptsdk_ctx_t *saved = ctx;
    t->deny = 1;
    if (zuptsdk_ctx_create(&ctx) != -2 || ctx != saved ||
        !strstr(zuptsdk_last_error_detail(), "[Out of memory]")) return 1;
    t->deny = 0;
    t->reenter = 1;
    if (zuptsdk_keypair_generate(ctx, &pair) || !pair || t->reentries != 2) return 1;
    zuptsdk_ctx_destroy(ctx);
    zuptsdk_keypair_destroy(pair);
    t->check_wipe = 0;
    return t->live[0] || t->live[1] || t->unwiped || t->unknown_frees ||
        !strstr(zuptsdk_last_error_detail(), "[Invalid argument]");
}

static int check_binding_helpers(void) {
    /* The error strings are part of the historical full SDK's diagnostics. */
    const char *messages[] = {
        "Success", "Invalid argument", "Out of memory", "I/O error", "Malformed header",
        "Wrong password", "Bad key", "AEAD authentication failed", "Key commitment mismatch",
        "Unsupported format version", "Buffer too small", "Password required", "Private key required",
        "Not supported", "Version mismatch", "Output too large", "Crypto primitive failed",
        "X25519 low-order point", "CSPRNG failure"
    };
    for (size_t i = 0; i < sizeof messages / sizeof messages[0]; i++) {
        if (strcmp(zuptsdk_strerror(-(int)i), messages[i])) return 1;
    }
    if (strcmp(zuptsdk_strerror(-99), "Internal error (please report)") ||
        strcmp(zuptsdk_strerror(-19), "Unknown error") ||
        strcmp(zuptsdk_strerror(1), "Unknown error") ||
        strcmp(zuptsdk_version_string(), "0.0.0-rust-preview")) return 1;
    uint8_t buf[] = {0xa5, 7, 0, 8, 9, 0x5a};
    const uint8_t expected[] = {0xa5, 0, 0, 0, 0, 0x5a};
    zuptsdk_secure_zero(NULL, 0);
    zuptsdk_secure_zero(buf, 0);
    zuptsdk_secure_zero(buf + 1, 4);
    return memcmp(buf, expected, sizeof buf) != 0;
}

/* Historical 2.0.3 semantics: both allocations come from the caller's hooks,
 * failures leave the slot unchanged and destroy wipes data and handle. */
static int check_secure_buffers(struct tracker *t) {
    zuptsdk_secure_buf_t *marker = (zuptsdk_secure_buf_t *)&marker, *buf = marker;
    const uint8_t secret[] = "synthetic secret";
    uint8_t *data = NULL;
    size_t size = 0;
    if (zuptsdk_version_check(0, 0, 0) || zuptsdk_version_check(2, 0, 3) != -15 ||
        !strstr(zuptsdk_last_error_detail(), "0.0.0-rust-preview")) return 1;
    if (zuptsdk_secure_buf_create(0, &buf) != -1 || buf != marker ||
        zuptsdk_secure_buf_create(65537, &buf) != -1 || buf != marker ||
        zuptsdk_secure_buf_from_data(NULL, 4, &buf) != -1 || buf != marker ||
        zuptsdk_secure_buf_create(16, NULL) != -1) return 1;
    t->deny = 1;
    if (zuptsdk_secure_buf_from_data(secret, sizeof secret, &buf) != -2 || buf != marker ||
        t->live[0] || t->live[1]) return 1;
    t->deny = 0;
    t->check_wipe = 1;
    if (zuptsdk_secure_buf_from_data(secret, sizeof secret, &buf) || buf == marker ||
        !t->live[0] || !t->live[1] ||
        zuptsdk_secure_buf_get(buf, &data, &size) || size != sizeof secret ||
        memcmp(data, secret, size) != 0) return 1;
    uint8_t *saved = data;
    if (zuptsdk_secure_buf_get(NULL, &data, &size) != -1 || data != saved ||
        zuptsdk_secure_buf_get(buf, NULL, &size) != -1) return 1;
    zuptsdk_secure_buf_destroy(buf);
    zuptsdk_secure_buf_destroy(NULL);
    t->check_wipe = 0;
    return t->live[0] || t->live[1] || t->unwiped || t->unknown_frees;
}

static void count_log(void *state, zuptsdk_log_level_t level, const char *msg) {
    (void)level; (void)msg;
    ++*(unsigned *)state;
}

static int no_progress(void *state, uint64_t done, uint64_t total) {
    (void)state; (void)done; (void)total;
    return 0;
}

/* Historical 2.0.3 setters store any log level and reject only a null ctx. */
static int check_callback_setters(struct tracker *t) {
    zuptsdk_ctx_t *ctx = NULL;
    zuptsdk_keypair_t *marker = (zuptsdk_keypair_t *)&marker, *pair = marker;
    unsigned logs = 0;
    if (zuptsdk_ctx_set_log_callback(NULL, count_log, ZUPTSDK_LOG_ERROR, &logs) != -1 ||
        zuptsdk_ctx_set_progress_callback(NULL, no_progress, NULL) != -1 ||
        zuptsdk_ctx_create(&ctx) || !ctx) return 1;
    if (zuptsdk_ctx_set_log_callback(ctx, count_log, (zuptsdk_log_level_t)-1, &logs) ||
        zuptsdk_ctx_set_log_callback(ctx, count_log, (zuptsdk_log_level_t)99, &logs) ||
        zuptsdk_ctx_set_progress_callback(ctx, no_progress, NULL) ||
        zuptsdk_ctx_set_progress_callback(ctx, NULL, NULL)) return 1;
    t->deny = 1;
    int rc = zuptsdk_keypair_generate(ctx, &pair);
    t->deny = 0;
    zuptsdk_ctx_destroy(ctx);
    /* Measured on 2.0.3: this failure is not reported to the log callback. */
    return rc != -2 || pair != marker || logs != 0 || t->live[0] || t->live[1];
}

static void count_ops(const char *op, int rc, size_t bytes, uint64_t ns, void *state) {
    (void)op; (void)rc; (void)bytes; (void)ns;
    ++*(unsigned *)state;
}

/* Expected values were measured on the historical 2.0.3 runtime. */
static int check_metrics(void) {
    const uint64_t expected[14] = {1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 40, 0, 7};
    unsigned ops = 0;
    metrics_t m;
    char text[1024], tiny[8];
    zuptsdk_metrics_reset();
    zuptsdk_set_op_log(count_ops, &ops);
    zuptsdk__metrics_record("encrypt_pq", 0, 40, 3);
    zuptsdk__metrics_record("decrypt_password", -7, 5, 4);
    zuptsdk_set_op_log(NULL, NULL);
    zuptsdk__metrics_record("unknown", 0, 0, 0);
    zuptsdk_metrics_snapshot(&m);
    zuptsdk_metrics_snapshot(NULL);
    if (ops != 2 || memcmp(m.v, expected, sizeof expected) != 0) return 1;
    int n = zuptsdk_metrics_render_prometheus(text, sizeof text);
    if (n <= 0 || (size_t)n != strlen(text) ||
        !strstr(text, "zuptsdk_encrypt_total{op=\"pq\"} 1\n") ||
        !strstr(text, "zuptsdk_failures_total{type=\"mac\"} 1\n") ||
        zuptsdk_metrics_render_prometheus(text, (size_t)n) != -1 ||
        zuptsdk_metrics_render_prometheus(tiny, sizeof tiny) != -1 ||
        strcmp(tiny, "# HELP ") != 0 ||
        zuptsdk_metrics_render_prometheus(NULL, 0) != -1) return 1;
    zuptsdk_metrics_reset();
    zuptsdk_metrics_snapshot(&m);
    for (size_t i = 0; i < 14; i++) if (m.v[i]) return 1;
    return 0;
}

/* Values and failure ordering measured on the historical 2.0.3 runtime. */
static int check_password_params(struct tracker *t) {
    password_params_t *marker = (password_params_t *)&marker, *p = marker;
    if (zuptsdk_password_params_create(0, &p) != -1 || p != marker ||
        zuptsdk_password_params_create(4, &p) != -1 || p != marker ||
        zuptsdk_password_params_create(1, NULL) != -1) return 1;
    t->deny = 1;
    int rc = zuptsdk_password_params_create(2, &p);
    t->deny = 0;
    if (rc != -2 || p != marker) return 1;
    t->check_wipe = 1;
    if (zuptsdk_password_params_create(3, &p) || p == marker || (void *)p != t->live[0] ||
        p->memory_kib != 1048576 || p->iterations != 4 || p->lanes != 4 ||
        zuptsdk_password_params_set_custom(p, 19455, 2, 1) != -1 ||
        !strstr(zuptsdk_last_error_detail(), "below OWASP min 19456") ||
        zuptsdk_password_params_set_custom(p, 19456, 1, 1) != -1 ||
        zuptsdk_password_params_set_custom(p, 19456, 2, 0) != -1 ||
        p->memory_kib != 1048576 ||
        zuptsdk_password_params_set_custom(p, 19456, 2, 1) ||
        p->memory_kib != 19456 || p->iterations != 2 || p->lanes != 1 ||
        zuptsdk_password_params_set_custom(NULL, 19456, 2, 1) != -1) return 1;
    zuptsdk_password_params_destroy(p);
    zuptsdk_password_params_destroy(NULL);
    t->check_wipe = 0;
    const char *info = zuptsdk_build_info();
    return t->live[0] || t->live[1] || t->unwiped || t->unknown_frees ||
        !info || strncmp(info, "libvuptsdk 0.0.0-rust-preview\n", 30) != 0;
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
    if (check_context(&t) || check_binding_helpers() || check_key_lifecycle(&t) || check_serialized_public(&t) || check_recipient_reader_bounds() != 0 || check_native_recipient(&t) != 0 ||
        check_password_blobs(&t) != 0 || check_secure_buffers(&t) != 0 ||
        check_callback_setters(&t) != 0 || check_metrics() != 0 ||
        check_password_params(&t) != 0) return 1;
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
