#ifndef FIM_CLI_OUTPUT_H
#define FIM_CLI_OUTPUT_H

#include "core/status.h"

/*
 * Makes an untrusted name safe to print on one line. Control characters (including C1) and bytes
 * that are not valid UTF-8 become \xNN, and a backslash becomes \\. Other text is unchanged.
 * The caller frees *escaped.
 */
fim_status fim_escape_name(const char *name, char **escaped);

#endif
