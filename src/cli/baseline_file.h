#ifndef FIM_CLI_BASELINE_FILE_H
#define FIM_CLI_BASELINE_FILE_H

/* What the commands that use a baseline have in common. */

#include "baseline/baseline.h"
#include "fs/fs.h"

/*
 * Reads and checks a baseline file. Prints the reason if that fails, and returns the exit code. On
 * success, which is FIM_EXIT_OK, the caller calls fim_baseline_free.
 */
int fim_load_baseline(const char *path, fim_baseline *baseline);

/* Opens a directory named by the user and finds its absolute path, which the caller frees. */
fim_status fim_open_root(const char *path, const fim_open_options *options, fim_node *root,
                         char **absolute);

#endif
