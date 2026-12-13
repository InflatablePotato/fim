#ifndef FIM_CLI_COMMANDS_H
#define FIM_CLI_COMMANDS_H

#include "cli/args.h"

/* Runs the command line and returns the process exit code. */
int fim_run(int argc, char **argv);

/* The commands that work on files. Each prints its own errors and returns the exit code. */
int fim_run_hash(const fim_args *args);

#endif
