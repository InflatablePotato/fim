/* SPDX-License-Identifier: Apache-2.0 */
#include "core/similar.h"
#include "test.h"

#include <stdbool.h>
#include <stdlib.h>

#define E_COMPOSED "\xC3\xA9"       /* U+00E9 */
#define E_DECOMPOSED "e\xCC\x81"    /* U+0065 U+0301 */
#define CAPITAL_COMPOSED "\xC3\x89" /* U+00C9 */

static void check(const char *a, const char *b, fim_similarity expected) {
    fim_similarity similarity;
    CHECK(fim_similar_compare(a, b, &similarity) == FIM_OK && similarity == expected);
    CHECK(fim_similar_compare(b, a, &similarity) == FIM_OK && similarity == expected);

    /* The keys must agree, because they decide which paths are compared at all. */
    char *x = NULL;
    char *y = NULL;
    CHECK(fim_similar_key(a, &x) == FIM_OK && fim_similar_key(b, &y) == FIM_OK);
    bool same = x != NULL && y != NULL && strcmp(x, y) == 0;
    CHECK(same == (expected != FIM_SIMILAR_NO || (x != NULL && strcmp(a, b) == 0)));
    free(x);
    free(y);
}

int main(void) {
    check("a/b", "a/b", FIM_SIMILAR_NO);
    check("a/b", "a/c", FIM_SIMILAR_NO);
    check("", "a", FIM_SIMILAR_NO);
    check("dir/README", "dir/readme", FIM_SIMILAR_CASE);
    check("Dir/readme", "dir/readme", FIM_SIMILAR_CASE);
    check(CAPITAL_COMPOSED, E_COMPOSED, FIM_SIMILAR_CASE);
    check("caf" E_COMPOSED, "caf" E_DECOMPOSED, FIM_SIMILAR_NORMALIZATION);
    check("caf" E_COMPOSED "/x", "caf" E_DECOMPOSED "/x", FIM_SIMILAR_NORMALIZATION);
    check("Caf" E_COMPOSED, "caf" E_DECOMPOSED, FIM_SIMILAR_BOTH);
    check("caf" CAPITAL_COMPOSED, "caf" E_DECOMPOSED, FIM_SIMILAR_BOTH);
    /* Hangul is composed by a rule instead of a table. */
    check("\xEA\xB0\x80", "\xE1\x84\x80\xE1\x85\xA1", FIM_SIMILAR_NORMALIZATION);

    check("caf" E_COMPOSED, "cafe", FIM_SIMILAR_NO);
    check("\xEF\xAC\x81", "fi", FIM_SIMILAR_CASE); /* full case folding expands this ligature */
    check("x\xC2\xB2", "x2", FIM_SIMILAR_NO);      /* only compatible */
    check("a\xE2\x80\x8B", "a", FIM_SIMILAR_NO);   /* an invisible character is not ignored */

    /* Names that are not Unicode: a lone byte, and an unpaired surrogate from Windows. */
    check("A\xFF", "a\xFF", FIM_SIMILAR_NO);
    check("A\xED\xA0\x80", "a\xED\xA0\x80", FIM_SIMILAR_NO);
    return TEST_RESULT();
}
