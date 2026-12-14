/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CLI_REPORT_FILE_H
#define FIM_CLI_REPORT_FILE_H

/* What the commands that make a report have in common. */

#include "cli/args.h"
#include "fs/fs.h"
#include "reporting/report.h"

/*
 * Prepares the file given with --report, before any work is done. *file is NULL if there is none.
 * Refuses to replace one of the baselines, its signature or the key. Prints the reason if that
 * fails, and returns the exit code. The caller calls fim_output_close in any case.
 */
int fim_open_report_file(const fim_args *args, const char *const *inputs, size_t input_count,
                         fim_output **file);

/* Tells whether two paths name the same existing file. */
bool fim_is_same_file(const char *a, const char *b);

/* Prints what comes before the results: the header, unless that is not wanted, and warnings. */
fim_status fim_print_report_start(const fim_args *args, const fim_report *report);

/*
 * Writes the report file if there is one, and prints the results and the summary. Returns the exit
 * code.
 */
int fim_complete_report(const fim_args *args, const fim_report *report, fim_output *file);

#endif
