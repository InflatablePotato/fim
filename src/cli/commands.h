/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CLI_COMMANDS_H
#define FIM_CLI_COMMANDS_H

#include "cli/args.h"

/* Runs the command line and returns the process exit code. */
int fim_run(int argc, char **argv);

/* The commands that work on files. Each prints its own errors and returns the exit code. */
int fim_run_hash(const fim_args *args);
int fim_run_init(const fim_args *args);
int fim_run_scan(const fim_args *args);
int fim_run_info(const fim_args *args);
int fim_run_verify(const fim_args *args);
int fim_run_diff(const fim_args *args);
int fim_run_export(const fim_args *args);
int fim_run_keygen(const fim_args *args);
int fim_run_sign(const fim_args *args);
int fim_run_check_sig(const fim_args *args);

#endif
