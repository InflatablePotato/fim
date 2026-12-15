/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/terminal.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "core/clock.h"
#include "core/progress.h"
#include "fs/fs.h"

enum { FIRST_DELAY = 1000, INTERVAL = 200 }; /* milliseconds */

static int64_t last_time; /* of the last change of the line, or when FIM started to count */
static int64_t delay;     /* until the next one */
static size_t shown;      /* length of the line on the screen */

bool fim_use_color(const fim_args *args) {
    return !args->no_color && !fim_fs_has_environment("NO_COLOR") && fim_fs_is_terminal(stdout);
}

/* Writes a number with commas between the thousands. */
static void format_number(uint64_t number, char text[32]) {
    char digits[24];
    int length = snprintf(digits, sizeof digits, "%" PRIu64, number);
    size_t used = 0;
    for (int i = 0; i < length; i++) {
        if (i > 0 && (length - i) % 3 == 0) {
            text[used++] = ',';
        }
        text[used++] = digits[i];
    }
    text[used] = '\0';
}

void fim_progress_text(uint64_t files, uint64_t bytes, char text[FIM_PROGRESS_TEXT_SIZE]) {
    static const char *const units[] = {"bytes", "KB", "MB", "GB", "TB", "PB", "EB"};
    char count[32];
    format_number(files, count);
    size_t unit = 0;
    uint64_t tenths = bytes;
    if (bytes >= 1000) { /* only multiples of a tenth from here on, so nothing overflows */
        tenths = bytes / 100;
        unit = 1;
        while (tenths >= 10000) {
            tenths /= 1000;
            unit++;
        }
        (void)snprintf(text, FIM_PROGRESS_TEXT_SIZE,
                       "Scanning... %s files, %" PRIu64 ".%" PRIu64 " %s", count, tenths / 10,
                       tenths % 10, units[unit]);
        return;
    }
    (void)snprintf(text, FIM_PROGRESS_TEXT_SIZE, "Scanning... %s files, %" PRIu64 " %s", count,
                   bytes, units[0]);
}

void fim_progress_clear(void) {
    if (shown > 0) {
        (void)fprintf(stderr, "\r%*s\r", (int)shown, "");
        (void)fflush(stderr);
        shown = 0;
    }
}

static void draw(uint64_t files, uint64_t bytes) {
    int64_t now = fim_clock_milliseconds();
    if (now < last_time) { /* the clock was set back */
        last_time = now;
    }
    if (now - last_time < delay) {
        return;
    }
    char text[FIM_PROGRESS_TEXT_SIZE];
    fim_progress_text(files, bytes, text);
    fim_progress_clear(); /* the new line can be shorter */
    (void)fputs(text, stderr);
    (void)fflush(stderr);
    shown = strlen(text);
    last_time = now;
    delay = INTERVAL;
}

void fim_progress_start(const fim_args *args) {
    last_time = fim_clock_milliseconds();
    delay = FIRST_DELAY;
    if (!args->quiet && fim_fs_is_terminal(stderr)) {
        fim_progress_watch(draw);
    }
}

void fim_progress_stop(void) {
    fim_progress_watch(NULL);
    fim_progress_clear();
}
