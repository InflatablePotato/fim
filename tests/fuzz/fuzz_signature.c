/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzz target for the parser of signature files. Any input is allowed to be rejected. One that is
 * accepted must be written and read back without any change, and must not vouch for anything.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/signature.h"

static void require(int condition, const char *what) {
    if (!condition) {
        (void)fprintf(stderr, "fuzz_signature: %s\n", what);
        abort();
    }
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    static fim_key *key;
    if (key == NULL) {
        require(fim_key_generate(&key) == FIM_OK, "cannot make a key");
    }
    fim_signature first;
    fim_baseline_error error;
    if (fim_signature_parse((const char *)data, size, &first, &error) != FIM_OK) {
        return 0;
    }
    char *text;
    size_t text_size;
    require(fim_signature_write(&first, &text, &text_size) == FIM_OK, "cannot write");
    fim_signature second;
    require(fim_signature_parse(text, text_size, &second, &error) == FIM_OK, "cannot read back");
    free(text);
    require(strcmp(first.key_fingerprint, second.key_fingerprint) == 0 &&
                memcmp(first.signature, second.signature, FIM_SIGNATURE_SIZE) == 0,
            "not the same");
    require(fim_key_verify(key, data, size, first.signature) == FIM_ERR_SIGNATURE, "forged");
    return 0;
}
