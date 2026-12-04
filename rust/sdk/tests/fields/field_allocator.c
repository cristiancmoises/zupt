/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "zuptsdk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Signatures from the public full SDK zuptsdk_easy.h. */
int zuptsdk_easy_encrypt_field(const uint8_t key[32], const char *plain, char **out);
int zuptsdk_easy_decrypt_field(const uint8_t key[32], const char *encoded, char **out);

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

int main(void) {
    uint8_t key[32] = {0}, wrong[32] = {1};
    /* The field reader accepts canonical padding. The frozen empty vector
     * ends in kA==; kB== has equivalent bytes but nonzero unused bits. */
    const char alias[] = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXLTUaZc0avlkfItwSacgtkB==";
    char marker, *encoded = &marker, *plain = &marker;
    struct tracker t = {0};
    zuptsdk_allocator_t hooks = { allocate, release, resize, &t };
    if (zuptsdk_set_allocator(&hooks) != 0) return 1;
    t.deny = 1;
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
    puts("PASS: full SDK field allocator pairing, allocation failure and authenticated outputs");
    return 0;
}
