/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_SIMILAR_H
#define FIM_CORE_SIMILAR_H

/*
 * Finds paths that look the same but are not: those that differ only in letter case or Unicode
 * normalisation, spec section 6.1. This only explains results and never changes them.
 */

#include "core/status.h"

typedef enum {
    FIM_SIMILAR_NO, /* also if the paths are equal */
    FIM_SIMILAR_CASE,
    FIM_SIMILAR_NORMALIZATION,
    FIM_SIMILAR_BOTH
} fim_similarity;

/*
 * Makes a text that is the same for all paths that are similar to each other. *key is NULL if the
 * path is not valid Unicode, which is similar to nothing. The caller frees *key.
 */
fim_status fim_similar_key(const char *path, char **key);

/* Tells in what two paths differ. */
fim_status fim_similar_compare(const char *a, const char *b, fim_similarity *similarity);

#endif
