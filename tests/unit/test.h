/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_TESTS_TEST_H
#define FIM_TESTS_TEST_H

#include <stdio.h>
#include <string.h>

static int test_failures;

/* Records a failure and carries on, so that one run shows every problem. */
#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            (void)fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #condition);          \
            test_failures++;                                                                       \
        }                                                                                          \
    } while (0)

#define CHECK_STR(actual, expected)                                                                \
    do {                                                                                           \
        const char *actual_ = (actual);                                                            \
        const char *expected_ = (expected);                                                        \
        if (actual_ == NULL || strcmp(actual_, expected_) != 0) {                                  \
            (void)fprintf(stderr, "%s:%d: got \"%s\", expected \"%s\"\n", __FILE__, __LINE__,      \
                          actual_ == NULL ? "(null)" : actual_, expected_);                        \
            test_failures++;                                                                       \
        }                                                                                          \
    } while (0)

#define TEST_RESULT() (test_failures == 0 ? 0 : 1)

#endif
