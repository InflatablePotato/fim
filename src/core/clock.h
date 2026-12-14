/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_CLOCK_H
#define FIM_CORE_CLOCK_H

#include <stdbool.h>
#include <stdint.h>

/* "YYYY-MM-DDTHH:MM:SSZ" and a terminator. */
#define FIM_TIME_TEXT_SIZE 21

/* Seconds since 1970-01-01 UTC, or a negative number if the clock is not available. */
int64_t fim_clock_now(void);

/* For measuring short times. It can jump if the clock is set. */
int64_t fim_clock_milliseconds(void);

/* Writes a time as RFC 3339 in UTC. Returns false outside the years 1970 to 9999. */
bool fim_time_format(int64_t seconds, char text[FIM_TIME_TEXT_SIZE]);

/* Tells whether text has the form that fim_time_format writes and a plausible value. */
bool fim_time_text_is_valid(const char *text);

#endif
