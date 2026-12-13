#ifndef FIM_CLI_ARGS_H
#define FIM_CLI_ARGS_H

#include <stdbool.h>

#include "core/status.h"
#include "crypto/digest.h"

typedef enum {
    FIM_COMMAND_HELP,
    FIM_COMMAND_VERSION,
    FIM_COMMAND_ALGORITHMS,
    FIM_COMMAND_HASH
} fim_command;

typedef struct {
    fim_command command;
    fim_algorithm algorithm;
    bool follow_symlinks;
    const char **files; /* points into argv */
    int file_count;
} fim_args;

typedef struct {
    const char *message;
    const char *subject; /* the offending argument, or NULL */
} fim_args_error;

/*
 * Parses the whole command line without any I/O. Returns FIM_ERR_USAGE with *error filled in, or
 * FIM_ERR_NO_MEMORY. On success the caller calls fim_args_free. argv must outlive *args.
 */
fim_status fim_args_parse(int argc, char **argv, fim_args *args, fim_args_error *error);

void fim_args_free(fim_args *args);

#endif
