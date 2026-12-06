// SPDX-License-Identifier: AGPL-3.0-or-later
#define _GNU_SOURCE 1
#include "../../../sdk/include/zuptsdk.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <windows.h>
#define unlink _unlink
#define rmdir _rmdir
#else
#include <unistd.h>
#endif

static int make_workspace(char *path, size_t capacity) {
#ifdef _WIN32
    /* TMPDIR is a private fixture parent. Exclusive mkdir also rejects a
     * directory created between choosing the name and creating it. */
    return _mktemp_s(path, capacity) == 0 && _mkdir(path) == 0;
#else
    (void)capacity;
    return mkdtemp(path) != NULL;
#endif
}

static int path_absent(const char *path) {
#ifdef _WIN32
    if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) return 0;
    DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
#else
    struct stat entry;
    return lstat(path, &entry) != 0 && errno == ENOENT;
#endif
}

static int cancel_after_work(void *userdata, uint64_t processed, uint64_t total) {
    (void)userdata;
    (void)total;
    return processed != 0;
}

static int write_bytes(const char *path, const void *data, size_t size) {
    FILE *file = fopen(path, "wb");
    if (!file) return -1;
    int result = fwrite(data, 1, size, file) == size ? 0 : -1;
    if (fclose(file) != 0) result = -1;
    return result;
}

static int same_file(const char *path, const void *expected, size_t expected_size) {
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    unsigned char bytes[256];
    const unsigned char *reference = expected;
    size_t offset = 0;
    int ok = 1;
    while (offset < expected_size) {
        size_t count = expected_size - offset;
        if (count > sizeof(bytes)) count = sizeof(bytes);
        if (fread(bytes, 1, count, file) != count ||
            memcmp(bytes, reference + offset, count) != 0) {
            ok = 0;
            break;
        }
        offset += count;
    }
    if (ok) ok = fgetc(file) == EOF && !ferror(file);
    if (fclose(file) != 0) ok = 0;
    return ok;
}

int main(void) {
    const unsigned char source_data[] =
        "SDK disk replacement fixture, no block device is opened.";
    const char old_data[] = "previous target contents";
    const char *tmpdir = getenv("TMPDIR");
    if (!tmpdir || !*tmpdir) {
        fprintf(stderr, "TMPDIR must name a private test directory\n");
        return 1;
    }
    char workspace[1024];
    if (snprintf(workspace, sizeof(workspace), "%s/zupt-sdk-files.XXXXXX", tmpdir) >=
            (int)sizeof(workspace) ||
        !make_workspace(workspace, sizeof(workspace))) {
        perror("create private workspace");
        return 1;
    }

    char source[1100], archive[1100], target[1100], cancel_archive[1100];
    snprintf(source, sizeof(source), "%s/source.raw", workspace);
    snprintf(archive, sizeof(archive), "%s/image.zupt", workspace);
    snprintf(target, sizeof(target), "%s/restore.raw", workspace);
    snprintf(cancel_archive, sizeof(cancel_archive), "%s/cancel.zupt", workspace);

    zuptsdk_ctx_t *ctx = NULL;
    int failed = zuptsdk_ctx_create(&ctx) != ZUPTSDK_OK;
    if (!failed && write_bytes(source, source_data, sizeof(source_data)) != 0) failed = 1;
    if (!failed && write_bytes(target, old_data, sizeof(old_data)) != 0) failed = 1;

    /* Backup cancellation occurs after staging and leaves no public archive. */
    if (!failed) {
        zuptsdk_ctx_set_progress_callback(ctx, cancel_after_work, NULL);
        int rc = zuptsdk_disk_backup(ctx, NULL, source, cancel_archive, NULL, NULL);
        if (rc != ZUPTSDK_ERR_CANCELLED || !path_absent(cancel_archive))
            failed = 1;
    }
    if (!failed) {
        zuptsdk_ctx_set_progress_callback(ctx, NULL, NULL);
        if (zuptsdk_disk_backup(ctx, NULL, source, archive, NULL, NULL) != ZUPTSDK_OK)
            failed = 1;
    }

    /* Cancellation after archive verification preserves the existing target. */
    if (!failed) {
        zuptsdk_ctx_set_progress_callback(ctx, cancel_after_work, NULL);
        int rc = zuptsdk_disk_restore(ctx, archive, target, NULL, NULL);
        if (rc != ZUPTSDK_ERR_CANCELLED || !same_file(target, old_data, sizeof(old_data)))
            failed = 1;
    }

    /* The archive cannot also be the output image. Preserve its bytes. */
    if (!failed) {
        zuptsdk_ctx_set_progress_callback(ctx, NULL, NULL);
        unsigned char archive_bytes[65536];
        struct stat before;
        FILE *file = fopen(archive, "rb");
        size_t archive_size = file ? fread(archive_bytes, 1, sizeof(archive_bytes), file) : 0;
        int readable = file && !ferror(file) && fgetc(file) == EOF;
        if (file && fclose(file) != 0) readable = 0;
        if (!readable || stat(archive, &before) != 0 ||
            (uint64_t)before.st_size != archive_size ||
            zuptsdk_disk_restore(ctx, archive, archive, NULL, NULL) == ZUPTSDK_OK ||
            !same_file(archive, archive_bytes, archive_size)) {
            failed = 1;
        }
    }

    /* Successful SDK restore atomically replaces one regular target file. */
    if (!failed) {
        if (zuptsdk_disk_restore(ctx, archive, target, NULL, NULL) != ZUPTSDK_OK ||
            !same_file(target, source_data, sizeof(source_data))) {
            failed = 1;
        }
    }

    if (ctx) zuptsdk_ctx_destroy(ctx);
    unlink(source);
    unlink(archive);
    unlink(target);
    unlink(cancel_archive);
    rmdir(workspace);
    if (failed) fprintf(stderr, "SDK disk replacement regression failed\n");
    else puts("public SDK file cancellation and replacement checks passed");
    return failed;
}
