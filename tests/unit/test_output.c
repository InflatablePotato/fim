/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>

#include "cli/output.h"
#include "test.h"

static void check_escape(const char *name, const char *expected) {
    char *escaped = NULL;
    CHECK(fim_escape_name(name, &escaped) == FIM_OK);
    CHECK_STR(escaped, expected);
    free(escaped);
}

int main(void) {
    /* Unchanged. */
    check_escape("", "");
    check_escape("dir/My file-1.txt", "dir/My file-1.txt");
    check_escape("-rf", "-rf");
    check_escape("caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80",
                 "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80");
    check_escape("\xC2\xA0", "\xC2\xA0"); /* first code point after the C1 controls */

    /* Control characters and backslash. */
    check_escape("a\nDigest: x", "a\\x0ADigest: x");
    check_escape("\t\r\x1B[31m\x7F", "\\x09\\x0D\\x1B[31m\\x7F");
    check_escape("\xC2\x9B", "\\xC2\\x9B");
    check_escape("dir\\x0A", "dir\\\\x0A");

    /* Invalid UTF-8: stray, truncated, overlong, surrogate, above U+10FFFF. */
    check_escape("a\xFF\x80z", "a\\xFF\\x80z");
    check_escape("\xE2\x82", "\\xE2\\x82");
    check_escape("\xC3", "\\xC3");
    check_escape("\xF0\x9F\x98", "\\xF0\\x9F\\x98");
    check_escape("\xC0\xAF", "\\xC0\\xAF");
    check_escape("\xE0\x80\x8A", "\\xE0\\x80\\x8A");
    check_escape("\xF0\x80\x80\x8A", "\\xF0\\x80\\x80\\x8A");
    check_escape("\xED\xA0\x80", "\\xED\\xA0\\x80");
    check_escape("\xF4\x90\x80\x80", "\\xF4\\x90\\x80\\x80");
    return TEST_RESULT();
}
