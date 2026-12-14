/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CLI_OUTPUT_H
#define FIM_CLI_OUTPUT_H

#include <stddef.h>

#include "core/status.h"

/*
 * Makes an untrusted name safe to print on one line. Control characters (including C1) and bytes
 * that are not valid UTF-8 become \xNN, and a backslash becomes \\. Other text is unchanged.
 * The caller frees *escaped.
 */
fim_status fim_escape_name(const char *name, char **escaped);

/* Prints "fim: <name>: <message>" on standard error, with a label if the status has one. Errors on
 * standard error itself have nowhere to be reported, so they are ignored. */
void fim_print_error(const char *name, fim_status status);

/* Prints "fim: <name>: <message>" on standard error, or without a name if it is NULL. */
void fim_print_message(const char *name, const char *message);

/* Prints text that has been made, unless status is already an error, and frees it. */
fim_status fim_print_bytes(fim_status status, char *text, size_t size);

/* Writes data to standard output without any change, also on Windows. */
fim_status fim_print_exactly(const char *data, size_t size);

/*
 * The name of an error in the JSON of hash and verify: those of a baseline, and more for objects
 * that the user named but that are not files.
 */
const char *fim_operand_error_name(fim_status error);

/* Prints an untrusted text on standard output, escaped. Output errors are left to the flush. */
fim_status fim_print_text(const char *text);

/* Flushes standard output, which surfaces write errors and keeps results and errors in order. */
fim_status fim_flush_stdout(void);

#endif
