/*
 * Fuzz target for the parser of checksum files. Any input is allowed, also lines that are not
 * valid, but what the parser returns must always be consistent.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "verification/checksum_file.h"

static void require(int condition, const char *what) {
    if (!condition) {
        (void)fprintf(stderr, "fuzz_checksums: %s\n", what);
        abort();
    }
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    /* The first byte selects the algorithm; the last choice is none. */
    if (size == 0) {
        return 0;
    }
    int choice = data[0] % (FIM_ALG_COUNT + 1);
    fim_algorithm algorithm = choice < FIM_ALG_COUNT ? (fim_algorithm)choice : FIM_ALG_DEFAULT;
    fim_checksums checksums;
    if (fim_checksums_parse((const char *)data + 1, size - 1,
                            choice < FIM_ALG_COUNT ? &algorithm : NULL, &checksums) != FIM_OK) {
        return 0;
    }
    size_t valid = 0;
    unsigned long long line = 0;
    for (size_t i = 0; i < checksums.count; i++) {
        const fim_checksum *item = &checksums.items[i];
        require(item->line > line, "lines out of order");
        line = item->line;
        if (!item->is_valid) {
            continue;
        }
        valid++;
        require(item->name != NULL && item->name[0] != '\0', "no name");
        require(fim_digest_text_is_valid(item->algorithm, item->digest), "invalid digest");
        require(choice == FIM_ALG_COUNT || item->algorithm == algorithm, "wrong algorithm");
    }
    require(valid == checksums.valid_count, "wrong count");
    fim_checksums_free(&checksums);
    return 0;
}
