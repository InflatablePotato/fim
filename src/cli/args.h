#ifndef FIM_CLI_ARGS_H
#define FIM_CLI_ARGS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/status.h"
#include "crypto/digest.h"

typedef enum {
    FIM_COMMAND_HELP,
    FIM_COMMAND_VERSION,
    FIM_COMMAND_ALGORITHMS,
    FIM_COMMAND_HASH,
    FIM_COMMAND_INIT,
    FIM_COMMAND_SCAN,
    FIM_COMMAND_INFO,
    FIM_COMMAND_VERIFY,
    FIM_COMMAND_DIFF,
    FIM_COMMAND_EXPORT
} fim_command;

typedef enum { FIM_FORMAT_TEXT, FIM_FORMAT_JSON, FIM_FORMAT_CSV } fim_format;

typedef struct {
    fim_command command;
    fim_algorithm algorithm;
    bool algorithm_given;
    bool force;
    const char *output;   /* NULL if not given, like the next five; these point into argv */
    const char *baseline; /* also set for info, whose only argument it is */
    const char *target;
    const char *report;
    const char *hash; /* valid for fim_checksum_from_text */
    const char *checksum_file;
    bool ignore_missing;
    bool quiet;
    bool verbose;
    bool no_color;
    fim_format format; /* of standard output */
    bool follow_symlinks;
    bool cross_mounts;
    bool include_offline;
    bool exclude_ignore_case;
    uint32_t max_depth; /* 0 if not given */
    const char **files; /* points into argv */
    size_t file_count;
    const char **excludes; /* valid patterns; points into argv */
    size_t exclude_count;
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
