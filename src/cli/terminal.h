/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CLI_TERMINAL_H
#define FIM_CLI_TERMINAL_H

/* What FIM does only if a person is watching, spec section 7.2. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cli/args.h"

/* Tells whether results on standard output get colours. */
bool fim_use_color(const fim_args *args);

/*
 * Shows a line on standard error that counts files and bytes, after one second. It does
 * nothing if standard error is not a terminal. fim_progress_stop removes the line.
 */
void fim_progress_start(const fim_args *args);
void fim_progress_stop(void);

/* Removes the line before something else is printed. It comes back later. */
void fim_progress_clear(void);

enum { FIM_PROGRESS_TEXT_SIZE = 128 };

/* Writes the text of the line, such as "Scanning... 12,345 files, 6.7 GB". */
void fim_progress_text(uint64_t files, uint64_t bytes, char text[FIM_PROGRESS_TEXT_SIZE]);

#endif
