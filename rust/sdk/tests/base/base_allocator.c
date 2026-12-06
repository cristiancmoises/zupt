/* SPDX-License-Identifier: Apache-2.0 */
/* Contract fixture for libvuptsdk-base 2.1.0-base.1. The adjacent symbol map
 * is byte-identical to libvuptsdk commit 76e99e705d9606d3e86e5f8997453f1024aa491e. */
#include "zuptsdk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Base-only declarations from the independent public zuptsdk.h. */
int zuptsdk_ctx_set_max_decompressed(zuptsdk_ctx_t *ctx, uint64_t max_bytes);
int zuptsdk_ctx_set_allow_legacy_no_ait(zuptsdk_ctx_t *ctx, int allow);

static void *count_malloc(void *state, size_t bytes) {
    void *p = malloc(bytes);
    if (p) (*(size_t *)state)++;
    return p;
}

static void count_free(void *state, void *p) {
    if (p) (*(size_t *)state)--;
    free(p);
}

static void *count_realloc(void *state, void *p, size_t bytes) {
    if (!p) return count_malloc(state, bytes);
    if (!bytes) {
        count_free(state, p);
        return NULL;
    }
    return realloc(p, bytes);
}

int main(void) {
    static const uint8_t sample[] = "base allocator ownership";
    size_t live = 0, archive_size = 0, output_size = 0;
    zuptsdk_allocator_t allocator = {count_malloc, count_free, count_realloc, &live};
    zuptsdk_ctx_t *ctx = NULL;
    uint8_t *archive = NULL, *output = NULL;
    int ok = zuptsdk_set_allocator(&allocator) == 0 &&
             strcmp(zuptsdk_version_string(), "2.1.0-base.1") == 0 &&
             zuptsdk_version_check(2, 1, 0) == 0 &&
             zuptsdk_version_check(2, 1, 1) != 0 &&
             zuptsdk_ctx_create(&ctx) == 0 && live > 0 &&
             zuptsdk_ctx_set_max_decompressed(NULL, 0) == ZUPTSDK_ERR_INVALID_ARG &&
             zuptsdk_ctx_set_allow_legacy_no_ait(NULL, 0) == ZUPTSDK_ERR_INVALID_ARG &&
             zuptsdk_ctx_set_allow_legacy_no_ait(ctx, -1) == ZUPTSDK_ERR_INVALID_ARG &&
             zuptsdk_ctx_set_allow_legacy_no_ait(ctx, 2) == ZUPTSDK_ERR_INVALID_ARG &&
             zuptsdk_ctx_set_allow_legacy_no_ait(ctx, 1) == 0 &&
             zuptsdk_ctx_set_allow_legacy_no_ait(ctx, 0) == 0 &&
             zuptsdk_ctx_set_max_decompressed(ctx, sizeof(sample)) == 0 &&
             zuptsdk_compress_buffer(ctx, NULL, "sample", sample, sizeof(sample),
                                     NULL, NULL, &archive, &archive_size) == 0 &&
             zuptsdk_extract_buffer(ctx, archive, archive_size, NULL, NULL,
                                    &output, &output_size) == 0 &&
             output_size == sizeof(sample) && memcmp(output, sample, sizeof(sample)) == 0;
    size_t before = live;
    zuptsdk_free(output);
    zuptsdk_free(archive);
    ok = ok && before >= 2 && live == before - 2;
    zuptsdk_ctx_destroy(ctx);
    if (!ok || live != 0) {
        fputs("base version or allocator ownership contract failed\n", stderr);
        return EXIT_FAILURE;
    }
    puts("PASS base version and allocator ownership for context and returned buffers");
    return EXIT_SUCCESS;
}
