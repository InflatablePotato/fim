#ifndef FIM_CLI_OUTPUT_H
#define FIM_CLI_OUTPUT_H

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

/* Flushes standard output, which surfaces write errors and keeps results and errors in order. */
fim_status fim_flush_stdout(void);

#endif
