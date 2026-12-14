/* SPDX-License-Identifier: Apache-2.0 */
#include "core/similar.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <utf8proc.h>

#include "core/path.h"

/* Compatibility forms, such as a ligature and its letters, are different names on every system. */
enum { NFC = UTF8PROC_NULLTERM | UTF8PROC_STABLE | UTF8PROC_COMPOSE };
enum { FOLDED = UTF8PROC_NULLTERM | UTF8PROC_STABLE | UTF8PROC_CASEFOLD };

static fim_status map(const char *path, unsigned options, char **result) {
    *result = NULL;
    if (!fim_path_is_text(path)) {
        return FIM_OK;
    }
    utf8proc_uint8_t *mapped = NULL;
    utf8proc_ssize_t length = utf8proc_map((const utf8proc_uint8_t *)path, 0, &mapped, options);
    if (length < 0) {
        return length == UTF8PROC_ERROR_NOMEM ? FIM_ERR_NO_MEMORY : FIM_ERR_NAME_TOO_LONG;
    }
    *result = (char *)mapped;
    return FIM_OK;
}

fim_status fim_similar_key(const char *path, char **key) {
    return map(path, (unsigned)NFC | (unsigned)FOLDED, key);
}

static fim_status is_same(const char *a, const char *b, unsigned options, bool *same) {
    char *x = NULL;
    char *y = NULL;
    fim_status status = map(a, options, &x);
    if (status == FIM_OK) {
        status = map(b, options, &y);
    }
    *same = status == FIM_OK && x != NULL && y != NULL && strcmp(x, y) == 0;
    free(y);
    free(x);
    return status;
}

fim_status fim_similar_compare(const char *a, const char *b, fim_similarity *similarity) {
    static const struct {
        unsigned options;
        fim_similarity similarity;
    } steps[] = {{(unsigned)NFC, FIM_SIMILAR_NORMALIZATION},
                 {(unsigned)FOLDED, FIM_SIMILAR_CASE},
                 {(unsigned)NFC | (unsigned)FOLDED, FIM_SIMILAR_BOTH}};
    *similarity = FIM_SIMILAR_NO;
    if (strcmp(a, b) == 0) {
        return FIM_OK;
    }
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        bool same;
        fim_status status = is_same(a, b, steps[i].options, &same);
        if (status != FIM_OK) {
            return status;
        }
        if (same) {
            *similarity = steps[i].similarity;
            return FIM_OK;
        }
    }
    return FIM_OK;
}
