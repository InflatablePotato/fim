/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>

#include "core/path.h"
#include "test.h"

#define COUNT(array) (sizeof(array) / sizeof(array)[0])

static void check_utf16(const uint16_t *units, size_t count, const char *expected) {
    char *path = NULL;
    CHECK(fim_path_from_utf16(units, count, &path) == FIM_OK);
    CHECK_STR(path, expected);
    free(path);

    uint16_t *back = NULL;
    size_t back_count = 0;
    CHECK(fim_path_to_utf16(expected, &back, &back_count) == FIM_OK);
    CHECK(back_count == count);
    CHECK(back != NULL && back_count == count && memcmp(back, units, count * sizeof *units) == 0);
    CHECK(back != NULL && back[back_count] == 0);
    free(back);
}

static void test_utf16(void) {
    static const uint16_t text[] = {'a', 0x7F, 0x80, 0x7FF, 0x800, 0xFFFF, 0xD83D, 0xDE00};
    check_utf16(text, COUNT(text), "a\x7F\xC2\x80\xDF\xBF\xE0\xA0\x80\xEF\xBF\xBF\xF0\x9F\x98\x80");

    /* Unpaired: high then letter, low first, reversed pair, high at the end. */
    static const uint16_t unpaired[] = {0xD800, 'a', 0xDC00, 0xD800, 0xD800};
    check_utf16(unpaired, COUNT(unpaired),
                "\xED\xA0\x80"
                "a\xED\xB0\x80\xED\xA0\x80\xED\xA0\x80");
    check_utf16(text, 0, "");

    static const uint16_t with_nul[] = {'a', 0, 'b'};
    char *path = NULL;
    CHECK(fim_path_from_utf16(with_nul, COUNT(with_nul), &path) == FIM_ERR_NAME_ENCODING);
    CHECK(path == NULL);

    /* Invalid bytes, and a pair written as two surrogates. */
    uint16_t *units = NULL;
    size_t count;
    CHECK(fim_path_to_utf16("a\xFF", &units, &count) == FIM_ERR_NAME_ENCODING);
    CHECK(fim_path_to_utf16("\xED\xA0\x80\xED\xB0\x80", &units, &count) == FIM_ERR_NAME_ENCODING);
    CHECK(units == NULL);
}

static void check_encode(const char *path, bool utf16, const char *base64, const char *display) {
    fim_path_text text;
    CHECK(fim_path_encode(path, utf16, &text) == FIM_OK);
    if (base64 == NULL) {
        CHECK_STR(text.path, path);
        CHECK(text.path_b64 == NULL && text.path_display == NULL);
    } else {
        CHECK(text.path == NULL);
        CHECK_STR(text.path_b64, base64);
        CHECK_STR(text.path_display, display);
    }
    fim_path_text_free(&text);
}

static void test_encode(void) {
    check_encode("dir/file", false, NULL, NULL);
    check_encode("dir/file", true, NULL, NULL);
    check_encode("new\nline \xF0\x9F\x98\x80", false, NULL, NULL);
    /* Composed and decomposed forms stay as they are. */
    check_encode("caf\xC3\xA9", false, NULL, NULL);
    check_encode("cafe\xCC\x81", false, NULL, NULL);

    check_encode("report\xFF", false, "cmVwb3J0/w==", "report\xEF\xBF\xBD"); /* spec 6.4 */
    check_encode("\xED\xA0\x80", false, "7aCA", "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD");
    /* Windows: the raw bytes are UTF-16LE, here 61 00 00 D8. */
    check_encode("a\xED\xA0\x80", true, "YQAA2A==", "a\xEF\xBF\xBD");
}

/* Two names that look the same to a human must stay two names. */
static void check_distinct(const char *a, const char *b, bool utf16) {
    const char *const names[] = {a, b};
    fim_path_text texts[2];
    for (size_t i = 0; i < COUNT(names); i++) {
        CHECK(fim_path_encode(names[i], utf16, &texts[i]) == FIM_OK);
        CHECK(texts[i].path == NULL && texts[i].path_b64 != NULL);
        char *decoded = NULL;
        CHECK(texts[i].path_b64 != NULL &&
              fim_path_decode(texts[i].path_b64, utf16, &decoded) == FIM_OK);
        CHECK_STR(decoded, names[i]);
        free(decoded);
    }
    CHECK_STR(texts[0].path_display, texts[1].path_display);
    CHECK(texts[0].path_b64 != NULL && texts[1].path_b64 != NULL &&
          strcmp(texts[0].path_b64, texts[1].path_b64) != 0);
    fim_path_text_free(&texts[0]);
    fim_path_text_free(&texts[1]);
}

static void test_same_display(void) {
    check_distinct("report\xFE", "report\xFF", false);
    check_distinct("a\xED\xA0\x80", "a\xED\xA0\x81", false);
    check_distinct("a\xED\xA0\x80", "a\xED\xA0\x81", true);
    /* A name that really contains U+FFFD is text, so it has no display form. */
    check_encode("report\xEF\xBF\xBD", false, NULL, NULL);
}

static fim_status validate(const char *path, bool windows) {
    return fim_path_validate(path, strlen(path), windows);
}

static void test_validate(void) {
    static const char *const valid[] = {"a", "a/b", "...", "..a/b..", ".hidden", "-rf", "a b\n"};
    for (size_t i = 0; i < COUNT(valid); i++) {
        CHECK(validate(valid[i], false) == FIM_OK);
        CHECK(validate(valid[i], true) == FIM_OK);
    }
    static const char *const invalid[] = {"",      "/",    "/a",   "a/",    "a//b", "..",
                                          "../a",  "a/..", ".",    "./a",   "a/.",  "a/../b",
                                          "a/./b", "//a",  "a/b/", "../..", "/.."};
    for (size_t i = 0; i < COUNT(invalid); i++) {
        CHECK(validate(invalid[i], false) == FIM_ERR_INVALID_PATH);
        CHECK(validate(invalid[i], true) == FIM_ERR_INVALID_PATH);
    }
    static const char *const invalid_on_windows[] = {"a\\..\\b", "\\a", "C:", "C:/a", "a:stream"};
    for (size_t i = 0; i < COUNT(invalid_on_windows); i++) {
        CHECK(validate(invalid_on_windows[i], false) == FIM_OK);
        CHECK(validate(invalid_on_windows[i], true) == FIM_ERR_INVALID_PATH);
    }
    CHECK(fim_path_validate("a\0b", 3, false) == FIM_ERR_INVALID_PATH);
}

static void test_device_names(void) {
    static const char *const devices[] = {
        "CON",        "con",        "Con.txt", "PRN",         "aux.tar.gz",  "NUL",
        "nul.",       "NUL...",     "nul ",    "NUL . .",     "nul .txt",    "COM1",
        "com9.log",   "LPT1",       "lpt5.",   "COM\xC2\xB9", "lpt\xC2\xB2", "LPT\xC2\xB3.x",
        "CONIN$",     "conout$.x",  "dir/CON", "CON/file",    "a\\nul",      "C:con",
        "nul:stream", "a/b/com3.c",
    };
    for (size_t i = 0; i < COUNT(devices); i++) {
        CHECK(fim_path_has_device_name(devices[i]));
    }
    static const char *const names[] = {
        "",         "CONS", "icon", "con_x", "xcon",        "COM",   "COM0",
        "COM10",    "LPT",  "lpt0", "COMA",  "COM\xC2\xB4", "CONIN", "CONOUT",
        "AUXX.txt", ".con", " con", "a/b",   "nul_dir/x",   "con-1", "readme.CON",
    };
    for (size_t i = 0; i < COUNT(names); i++) {
        CHECK(!fim_path_has_device_name(names[i]));
    }
}

static void test_join(void) {
    static const char *const cases[][3] = {
        {"", "a", "a"}, {"a", "b", "a/b"}, {"a/", "b", "a/b"}, {"/", "a", "/a"}};
    for (size_t i = 0; i < COUNT(cases); i++) {
        char *joined = NULL;
        CHECK(fim_path_join(cases[i][0], cases[i][1], &joined) == FIM_OK);
        CHECK_STR(joined, cases[i][2]);
        free(joined);
    }
}

int main(void) {
    test_utf16();
    test_encode();
    test_same_display();
    test_validate();
    test_device_names();
    test_join();
    return TEST_RESULT();
}
