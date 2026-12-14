/* SPDX-License-Identifier: Apache-2.0 */
#include "core/interrupt.h"

#include <signal.h>
#include <stddef.h>

static volatile sig_atomic_t interrupted;

static void on_signal(int number) {
    interrupted = 1;
    (void)signal(number, SIG_DFL);
}

static void catch_signal(int number) {
    /* A program started in the background can have been told to ignore it. */
    if (signal(number, on_signal) == SIG_IGN) {
        (void)signal(number, SIG_IGN);
    }
}

void fim_interrupt_init(void) {
    static const int numbers[] = {
        SIGINT,
        SIGTERM,
#ifdef SIGBREAK /* Windows: Ctrl-Break */
        SIGBREAK,
#endif
    };
    for (size_t i = 0; i < sizeof numbers / sizeof numbers[0]; i++) {
        catch_signal(numbers[i]);
    }
}

bool fim_interrupted(void) {
    return interrupted != 0;
}
