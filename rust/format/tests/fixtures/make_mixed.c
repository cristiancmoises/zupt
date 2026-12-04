/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Regenerate in an empty directory. Link with the C reference objects and
 * their normal libraries, omitting zupt_main.o. The CLI selects LZHP, while
 * the archive API can select pure LZH (wire ID 9).
 */
#include "zupt.h"

int main(void) {
    const char *member = "mixed.bin";
    FILE *sample = fopen(member, "wbx");
    if (!sample) return 1;
    /* Highly compressible blocks with and without repeated runs of zero,
     * followed by a short tail which the encoder will store verbatim. */
    for (unsigned i = 0; i < 65536; ++i)
        if (fputc("abacaba"[i % 7], sample) == EOF) return 1;
    for (unsigned i = 0; i < 65536; ++i)
        if (fputc(i % 43 == 0 ? 73 : 0, sample) == EOF) return 1;
    if (fwrite("END", 1, 3, sample) != 3 || fclose(sample)) return 1;
    zupt_options_t opts;
    zupt_default_options(&opts);
    opts.threads = 1;
    opts.quiet = 1;
    opts.codec_id = ZUPT_CODEC_ZUPT_LZH;
    opts.block_size = 65536;
    return zupt_compress_files("mixed.zupt", &member, &member, 1, &opts) != ZUPT_OK;
}
