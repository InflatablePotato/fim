/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>

#include "core/exclude.h"
#include "test.h"

#define COUNT(array) (sizeof(array) / sizeof(array)[0])

static bool matches(const char *pattern, const char *path, bool is_directory, bool ignore_case) {
    fim_exclude *exclude = NULL;
    CHECK(fim_exclude_new(&pattern, 1, ignore_case, &exclude) == FIM_OK);
    bool result = fim_exclude_matches(exclude, path, is_directory);
    fim_exclude_free(exclude);
    return result;
}

static void test_table(void) {
    static const struct {
        const char *pattern;
        const char *path;
        bool expected;
    } cases[] = {
        /* Any depth without "/". */
        {"*.log", "a.log", true},
        {"*.log", "x/y/a.log", true},
        {"*.log", ".log", true},
        {"*.log", "a.log.gz", false},
        {"name", "x/name", true},
        {"name", "name/x", false}, /* the walker never gets here */
        {"name", "names", false},
        {"**", "x/y", true},

        /* Anchored by a leading or inner slash. */
        {"/a.log", "a.log", true},
        {"/a.log", "x/a.log", false},
        {"x/a.log", "x/a.log", true},
        {"x/a.log", "y/x/a.log", false},
        {"/*", "a", true},
        {"/*", "x/a", false},

        /* "*" and "?" stay in one segment; "**" does not. */
        {"x/*", "x/a", true},
        {"x/*", "x/y/a", false},
        {"x?a", "x/a", false},
        {"**/a", "a", true},
        {"**/a", "x/y/a", true},
        {"x/**", "x", false},
        {"x/**", "x/a", true},
        {"x/**", "x/y/a", true},
        {"x/**/a", "x/a", true},
        {"x/**/a", "x/y/z/a", true},
        {"x/**/a", "x/y/b", false},
        {"x/**/y/*.c", "x/y/q/y/a.c", true},
        {"**/**/a", "a", true},
        {"x**y/z", "x--y/z", true},
        {"x**y/z", "x/y/z", false},

        /* Backtracking. */
        {"*ab", "aab", true},
        {"a*b*c", "a-b-b-c", true},
        {"a*b*c", "a-c-b", false},

        /* Characters, not bytes; an invalid byte is one character. */
        {"?", "\xE2\x82\xAC", true},
        {"??", "\xE2\x82\xAC", false},
        {"a?", "a\xFF", true},
        {"a\xFF", "a\xFF", true},
        {"[\xC3\xA0-\xC3\xBF]", "\xC3\xA9", true},

        /* Classes. */
        {"[abc]", "b", true},
        {"[a-c]x", "bx", true},
        {"[a-c]x", "dx", false},
        {"[!a-c]", "d", true},
        {"[^a-c]", "b", false},
        {"[]a]", "]", true},
        {"[a-]", "-", true},
        {"[\\]]", "]", true},

        /* Escapes and ordinary characters. */
        {"\\*", "*", true},
        {"\\*", "a", false},
        {"\\!important", "!important", true},
        {"#x", "#x", true},
        {"a b", "a b", true},
        {"A", "a", false},
    };
    for (size_t i = 0; i < COUNT(cases); i++) {
        if (matches(cases[i].pattern, cases[i].path, false, false) != cases[i].expected) {
            (void)fprintf(stderr, "pattern \"%s\", path \"%s\"\n", cases[i].pattern, cases[i].path);
            CHECK(false);
        }
    }
}

static void test_directories(void) {
    CHECK(matches("cache/", "cache", true, false));
    CHECK(matches("cache/", "x/cache", true, false));
    CHECK(!matches("cache/", "cache", false, false));
    CHECK(matches("/cache/", "cache", true, false));
    CHECK(!matches("/cache/", "x/cache", true, false));
    CHECK(matches("cache", "cache", true, false));
}

static void test_ignore_case(void) {
    CHECK(matches("*.LOG", "a.log", false, true));
    CHECK(matches("[a-c]", "B", false, true));
    CHECK(!matches("[!a-c]", "B", false, true));
    CHECK(matches("X/**/y", "x/q/Y", false, true));
    CHECK(!matches("\xC3\x89", "\xC3\xA9", false, true)); /* ASCII only */
}

static void test_malformed(void) {
    static const char *const patterns[] = {
        "",    "/",     "//",   "!a",   "a//b",        "//a",         "a//",  ".",
        "..",  "./a",   "a/..", "[",    "[a",          "[]",          "[!]",  "[b-a]",
        "a\\", "a\\/b", "[/]",  "a\\b", "dir\\sub\\1", "[[:alpha:]]", "[a\\",
    };
    for (size_t i = 0; i < COUNT(patterns); i++) {
        fim_exclude *exclude = NULL;
        if (fim_exclude_check(patterns[i]) != FIM_ERR_USAGE) {
            (void)fprintf(stderr, "accepted \"%s\"\n", patterns[i]);
            CHECK(false);
        }
        const char *list[] = {"ok", patterns[i]};
        CHECK(fim_exclude_new(list, 2, false, &exclude) == FIM_ERR_USAGE);
        CHECK(exclude == NULL);
    }
}

/* Exponential with naive backtracking; the test timeout is the assertion. */
static void test_hostile(void) {
    char name[2001];
    memset(name, 'a', sizeof name - 1);
    name[sizeof name - 1] = '\0';
    CHECK(!matches("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b", name, false, false));

    for (size_t i = 1; i < sizeof name - 1; i += 2) {
        name[i] = '/';
    }
    name[sizeof name - 2] = 'a';
    CHECK(!matches("**/a/**/a/**/a/**/a/**/a/**/a/**/a/**/a/**/a/**/a/**/b", name, false, false));
}

static void test_list(void) {
    static const char *const patterns[] = {"*.log", "cache/"};
    fim_exclude *exclude = NULL;
    CHECK(fim_exclude_new(patterns, 2, false, &exclude) == FIM_OK);
    CHECK(fim_exclude_matches(exclude, "a.log", false));
    CHECK(fim_exclude_matches(exclude, "cache", true));
    CHECK(!fim_exclude_matches(exclude, "a.txt", false));
    fim_exclude_free(exclude);

    CHECK(fim_exclude_new(NULL, 0, false, &exclude) == FIM_OK);
    CHECK(!fim_exclude_matches(exclude, "a", false));
    fim_exclude_free(exclude);
    CHECK(!fim_exclude_matches(NULL, "a", false));
}

static void test_below(void) {
    static const char *const patterns[] = {"cache/", "/top/*.log"};
    fim_exclude *exclude = NULL;
    CHECK(fim_exclude_new(patterns, 2, false, &exclude) == FIM_OK);
    char inside[] = "a/cache/b/c";
    char log[] = "top/x.log";
    char other[] = "a/b/cache";
    CHECK(!fim_exclude_matches(exclude, inside, false));
    CHECK(fim_exclude_matches_below(exclude, inside, false));
    CHECK_STR(inside, "a/cache/b/c");
    CHECK(fim_exclude_matches_below(exclude, log, false));
    CHECK(!fim_exclude_matches_below(exclude, other, false));
    CHECK(fim_exclude_matches_below(exclude, other, true));
    CHECK(!fim_exclude_matches_below(NULL, other, true));
    fim_exclude_free(exclude);
}

int main(void) {
    test_table();
    test_directories();
    test_ignore_case();
    test_malformed();
    test_hostile();
    test_list();
    test_below();
    return TEST_RESULT();
}
