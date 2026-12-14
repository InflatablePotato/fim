/* SPDX-License-Identifier: Apache-2.0 */
#include "core/clock.h"

#include <string.h>
#include <time.h>

int64_t fim_clock_now(void) {
    return (int64_t)time(NULL);
}

int64_t fim_clock_milliseconds(void) {
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) == 0) {
        return 0;
    }
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void put_digits(char *out, int count, int64_t number) {
    for (int i = count - 1; i >= 0; i--) {
        out[i] = (char)('0' + number % 10);
        number /= 10;
    }
}

/* C17 has only gmtime, which MSVC rejects as unsafe; the replacements differ between systems. */
bool fim_time_format(int64_t seconds, char text[FIM_TIME_TEXT_SIZE]) {
    const int64_t day_seconds = 86400;
    const int64_t end = 253402300800; /* 10000-01-01 */
    if (seconds < 0 || seconds >= end) {
        return false;
    }
    int64_t rest = seconds % day_seconds;

    /* Count from 0000-03-01, so that a leap day is the last day of its year. 400 years always have
     * 146097 days. */
    int64_t days = seconds / day_seconds + 719468;
    int64_t era = days / 146097;
    int64_t day = days % 146097;
    int64_t year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    day -= 365 * year + year / 4 - year / 100;
    int64_t month = (5 * day + 2) / 153; /* 0 is March */
    day -= (153 * month + 2) / 5;
    year += 400 * era + (month >= 10 ? 1 : 0);

    memcpy(text, "0000-00-00T00:00:00Z", FIM_TIME_TEXT_SIZE);
    put_digits(text, 4, year);
    put_digits(text + 5, 2, month < 10 ? month + 3 : month - 9);
    put_digits(text + 8, 2, day + 1);
    put_digits(text + 11, 2, rest / 3600);
    put_digits(text + 14, 2, rest / 60 % 60);
    put_digits(text + 17, 2, rest % 60);
    return true;
}

static int two_digits(const char *text) {
    return 10 * (text[0] - '0') + (text[1] - '0');
}

bool fim_time_text_is_valid(const char *text) {
    static const char form[] = "0000-00-00T00:00:00Z";
    if (strlen(text) != sizeof form - 1) {
        return false;
    }
    for (size_t i = 0; i < sizeof form - 1; i++) {
        bool matches = form[i] == '0' ? text[i] >= '0' && text[i] <= '9' : text[i] == form[i];
        if (!matches) {
            return false;
        }
    }
    int month = two_digits(text + 5);
    int day = two_digits(text + 8);
    return month >= 1 && month <= 12 && day >= 1 && day <= 31 && two_digits(text + 11) < 24 &&
           two_digits(text + 14) < 60 && two_digits(text + 17) <= 60;
}
