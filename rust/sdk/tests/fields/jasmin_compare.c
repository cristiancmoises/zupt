/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "zupt_jasmin.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

extern int zuptsdk_constant_time_compare(const void *, const void *, size_t);

/* Compare the exported Rust ABI with the generated Jasmin MAC verifier.
 * The buffers are 32 bytes as required by the Jasmin routine. */
static int check(const uint8_t *left, const uint8_t *right, int expected)
{
    int rust = zuptsdk_constant_time_compare(left, right, 32);
    int jasmin = zupt_mac_verify_ct(left, right) != 0;
    return rust == expected && jasmin == expected;
}

int main(void)
{
    uint8_t left[32], right[32];
    for (size_t i = 0; i < sizeof left; ++i)
        left[i] = (uint8_t)(17 + i * 13);
    memcpy(right, left, sizeof right);
    if (!check(left, right, 0)) return 1;
    for (size_t i = 0; i < sizeof right; ++i) {
        for (unsigned delta = 1; delta <= 255; ++delta) {
            right[i] = left[i] ^ (uint8_t)delta;
            if (!check(left, right, 1)) {
                fprintf(stderr, "comparison mismatch at byte %zu, delta %u\n", i, delta);
                return 1;
            }
        }
        right[i] = left[i];
    }
    puts("PASS: Rust and Jasmin agree on equal MACs and 8160 single-byte changes");
    return 0;
}
