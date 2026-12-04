// SPDX-License-Identifier: AGPL-3.0-or-later
// Exercise the C boundary independently of the Rust representation.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zuptsdk.h"

typedef struct {
    size_t live;
    int fail, watch, wiped;
    void *secure_allocation;
    const uint8_t *secret;
    size_t secret_size;
} allocations;
static void *allocate(void *ud, size_t size) {
    allocations *state = ud;
    if (state->fail) return NULL;
    void *p = malloc(size);
    if (p) {
        ++state->live;
        if (state->watch && size >= 4096) state->secure_allocation = p;
    }
    return p;
}
static void release(void *ud, void *p) {
    allocations *state = ud;
    if (!p) return;
    if (state->watch && p == state->secure_allocation) {
        assert(state->secret && state->secret_size);
        for (size_t i = 0; i < state->secret_size; ++i) assert(state->secret[i] == 0);
        state->wiped = 1;
    }
    assert(state->live > 0);
    --state->live;
    free(p);
}
static void *resize(void *ud, void *p, size_t n) {
    if (!n) { release(ud, p); return NULL; }
    if (!p) return allocate(ud, n);
    return realloc(p, n);
}
typedef struct { uint64_t last; unsigned calls; } progress_state;
static int monotonic(void *ud, uint64_t done, uint64_t total) {
    progress_state *state = ud;
    if (done < state->last || (total && done > total)) return 1;
    state->last = done;
    ++state->calls;
    return 0;
}
static int cancel(void *ud, uint64_t done, uint64_t total) {
    (void)done; (void)total;
    ++*(int *)ud;
    return 1;
}
static void report(void *ud, zuptsdk_log_level_t level, const char *message) {
    assert(level == ZUPTSDK_LOG_ERROR && *message);
    ++*(int *)ud;
    assert(zuptsdk_version_check(2, 0, 0) == ZUPTSDK_ERR_VERSION_MISMATCH);
}
typedef struct { unsigned char *data; size_t len, pos; } stream;
static int64_t entrust(void *ud, uint8_t *dst, size_t max) {
    stream *s = ud;
    size_t n = s->len - s->pos;
    if (n > max) n = max;
    memcpy(dst, s->data + s->pos, n);
    s->pos += n;
    return (int64_t)n;
}
static int64_t oversized(void *ud, uint8_t *dst, size_t max) {
    (void)ud; (void)dst;
    return (int64_t)max + 1;
}
static int64_t short_write(void *ud, const uint8_t *src, size_t n) {
    (void)ud; (void)src;
    return (int64_t)n - 1;
}
static int64_t collect(void *ud, const uint8_t *src, size_t n) {
    stream *s = ud;
    if (s->pos > s->len || n > s->len - s->pos) return -1;
    memcpy(s->data + s->pos, src, n);
    s->pos += n;
    return (int64_t)n;
}
int main(int argc, char **argv) {
    assert(strcmp(zuptsdk_implementation(), "Rust") == 0);
    assert(strcmp(zuptsdk_version_string(), "1.0.0") == 0);
    allocations a = {0};
    zuptsdk_allocator_t hooks = {allocate, release, resize, &a};
    assert(zuptsdk_set_allocator(&hooks) == ZUPTSDK_OK);
    zuptsdk_ctx_t *ctx = (zuptsdk_ctx_t *)(uintptr_t)1;
    a.fail = 1;
    assert(zuptsdk_ctx_create(&ctx) == ZUPTSDK_ERR_NO_MEMORY && ctx == NULL);
    a.fail = 0;
    assert(zuptsdk_ctx_create(&ctx) == 0);
    zuptsdk_secure_buf_t *locked;
    a.watch = 1;
    assert(zuptsdk_secure_buf_create(32, &locked) == 0);
    uint8_t *secret;
    assert(zuptsdk_secure_buf_get(locked, &secret, &a.secret_size) == 0);
    assert(a.secret_size == 32);
    a.secret = secret;
    memset(secret, 0xA5, a.secret_size);
    zuptsdk_secure_buf_destroy(locked);
    assert(a.wiped);
    a.watch = 0;
    assert(zuptsdk_ctx_set_threads(ctx, 1) == 0);
    zuptsdk_options_t *opts = NULL;
    assert(zuptsdk_options_create(&opts) == 0);
    assert(zuptsdk_options_set_codec(opts, ZUPTSDK_CODEC_LZH) == 0);
    unsigned char plain[24576], encoded[32768], restored[sizeof plain];
    for (size_t i = 0; i < sizeof plain; ++i) plain[i] = (uint8_t)((i / 4) % 251);
    stream in = {plain, sizeof plain, 0}, arc = {encoded, sizeof encoded, 0};
    assert(zuptsdk_compress_stream(ctx, opts, oversized, NULL, "input.bin", 0, collect, &arc, NULL, NULL) == ZUPTSDK_ERR_IO);
    assert(arc.pos == 0);
    assert(zuptsdk_compress_stream(ctx, opts, entrust, &in, "input.bin", 0, short_write, NULL, NULL, NULL) == ZUPTSDK_ERR_IO);
    in.pos = 0;
    progress_state counts = {0};
    assert(zuptsdk_ctx_set_progress_callback(ctx, monotonic, &counts) == 0);
    if (zuptsdk_compress_stream(ctx, opts, entrust, &in, "input.bin", 0, collect, &arc, NULL, NULL) != 0) {
        fputs("stream compression progress regressed\n", stderr); return 1;
    }
    assert(counts.calls >= 2 && counts.last >= sizeof plain);
    assert(arc.pos > 64 && arc.pos < sizeof plain);
    /* Frame header after the fixed archive header: sync, type, LE codec. */
    assert(encoded[64+3] == 9 && encoded[64+4] == 0);
    zuptsdk_archive_info_t *info = NULL;
    assert(zuptsdk_archive_info_read(ctx, encoded, arc.pos, &info) == 0);
    assert(zuptsdk_archive_info_format_major(info) == encoded[6]);
    assert(zuptsdk_archive_info_format_minor(info) == encoded[7]);
    assert(zuptsdk_archive_info_size(info) == arc.pos);
    assert(zuptsdk_archive_info_block_count(info) == 1);
    uint64_t nanoseconds = 0;
    for (unsigned i = 0; i < 8; ++i) nanoseconds |= (uint64_t)encoded[12+i] << (8*i);
    assert(zuptsdk_archive_info_created_unix(info) == (int64_t)(nanoseconds / 1000000000));
    const char *id = zuptsdk_archive_info_uuid(info);
    char hex[33]; size_t used = 0;
    assert(strlen(id) == 36);
    for (size_t i = 0; i < 36; ++i) if (id[i] != '-') hex[used++] = id[i];
    assert(used == 32); hex[32] = 0;
    for (size_t i = 0; i < 16; ++i) {
        char pair[3] = {hex[2*i], hex[2*i + 1], 0};
        assert(strtoul(pair, NULL, 16) == encoded[20+i]);
    }
    zuptsdk_archive_info_destroy(info);
    stream archive = {encoded, arc.pos, 0}, output = {restored, sizeof restored, 0};
    counts = (progress_state){0};
    if (zuptsdk_decompress_stream(ctx, entrust, &archive, collect, &output, NULL, NULL) != 0) {
        fputs("stream extraction progress regressed\n", stderr); return 1;
    }
    assert(counts.calls >= 2 && counts.last == arc.pos + sizeof plain);
    assert(output.pos == sizeof plain && !memcmp(plain, restored, sizeof plain));
    int progress = 0, logs = 0;
    assert(zuptsdk_ctx_set_progress_callback(ctx, cancel, &progress) == 0);
    assert(zuptsdk_ctx_set_log_callback(ctx, report, ZUPTSDK_LOG_DEBUG, &logs) == 0);
    uint8_t *result = NULL; size_t size = 0;
    assert(zuptsdk_extract_buffer(ctx, encoded, arc.pos, NULL, NULL, &result, &size) == ZUPTSDK_ERR_CANCELLED);
    assert(progress && logs == 1 && !result && !size);
    assert(strstr(zuptsdk_last_error_detail(), "cancel"));
    assert(zuptsdk_ctx_set_progress_callback(ctx,NULL,NULL) == 0);
    assert(zuptsdk_ctx_set_log_callback(ctx,NULL,ZUPTSDK_LOG_ERROR,NULL) == 0);
    if (argc == 3) {
        FILE *f = fopen(argv[1], "wb"); assert(f);
        assert(fwrite(encoded, 1, arc.pos, f) == arc.pos && !fclose(f));
        f = fopen(argv[2], "wb"); assert(f);
        assert(fwrite(plain, 1, sizeof plain, f) == sizeof plain && !fclose(f));
    }
    zuptsdk_options_destroy(opts); zuptsdk_ctx_destroy(ctx);
    assert(a.live == 0);
    puts("public SDK ABI regression checks passed");
    return 0;
}
