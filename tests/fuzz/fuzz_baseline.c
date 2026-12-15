/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzz target for the baseline parser. Any input is allowed to be rejected. One that is accepted
 * must be written and read back without any change.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/baseline.h"

static void require(int condition, const char *what) {
    if (!condition) {
        (void)fprintf(stderr, "fuzz_baseline: %s\n", what);
        abort();
    }
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    fim_baseline baseline;
    fim_baseline_error error;
    if (fim_baseline_parse((const char *)data, size, &baseline, &error) != FIM_OK) {
        return 0;
    }
    char *first;
    size_t first_size;
    require(fim_baseline_write(&baseline, &first, &first_size) == FIM_OK, "cannot write");
    fim_baseline_free(&baseline);

    char *second;
    size_t second_size;
    require(fim_baseline_parse(first, first_size, &baseline, &error) == FIM_OK, "cannot read back");
    require(fim_baseline_write(&baseline, &second, &second_size) == FIM_OK, "cannot write again");
    fim_baseline_free(&baseline);

    require(first_size == second_size && memcmp(first, second, first_size) == 0, "not the same");
    free(first);
    free(second);
    return 0;
}
