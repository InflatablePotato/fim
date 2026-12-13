#include "cli/args.h"

#include <stdlib.h>
#include <string.h>

#include "core/exclude.h"

static fim_status usage_error(fim_args_error *error, const char *message, const char *subject) {
    error->message = message;
    error->subject = subject;
    return FIM_ERR_USAGE;
}

static fim_status parse_command(const char *word, fim_args *args, fim_args_error *error) {
    static const struct {
        const char *word;
        fim_command command;
    } commands[] = {
        {"--help", FIM_COMMAND_HELP},
        {"--version", FIM_COMMAND_VERSION},
        {"algorithms", FIM_COMMAND_ALGORITHMS},
        {"hash", FIM_COMMAND_HASH},
    };

    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++) {
        if (strcmp(word, commands[i].word) == 0) {
            args->command = commands[i].command;
            return FIM_OK;
        }
    }
    return usage_error(error, word[0] == '-' ? "unknown option" : "unknown command", word);
}

/*
 * Matches argv[*index] against an option that takes a value, written "-x value", "--name value" or
 * "--name=value". *value is NULL if it is another option.
 */
static fim_status option_value(int argc, char **argv, int *index, const char *short_name,
                               const char *long_name, const char **value, fim_args_error *error) {
    const char *arg = argv[*index];
    size_t length = strlen(long_name);
    *value = NULL;
    if (strncmp(arg, long_name, length) == 0 && arg[length] == '=') {
        *value = arg + length + 1;
        return FIM_OK;
    }
    if (strcmp(arg, short_name) != 0 && strcmp(arg, long_name) != 0) {
        return FIM_OK;
    }
    if (*index + 1 == argc) {
        return usage_error(error, "missing value for option", arg);
    }
    *value = argv[++*index];
    return FIM_OK;
}

static bool parse_flag(const char *arg, fim_args *args) {
    if (strcmp(arg, "--follow-symlinks") == 0) {
        args->follow_symlinks = true;
    } else if (strcmp(arg, "--cross-mounts") == 0) {
        args->cross_mounts = true;
    } else if (strcmp(arg, "--include-offline") == 0) {
        args->include_offline = true;
    } else if (strcmp(arg, "--exclude-icase") == 0) {
        args->exclude_ignore_case = true;
    } else {
        return false;
    }
    return true;
}

static fim_status parse_hash(int argc, char **argv, fim_args *args, fim_args_error *error) {
    bool options_ended = false;

    for (int i = 2; i < argc; i++) {
        const char *arg = argv[i];

        /* A lone "-" is an ordinary file name. */
        if (options_ended || arg[0] != '-' || arg[1] == '\0') {
            args->files[args->file_count++] = arg;
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            options_ended = true;
            continue;
        }
        if (parse_flag(arg, args)) {
            continue;
        }

        const char *value;
        fim_status status = option_value(argc, argv, &i, "-a", "--algorithm", &value, error);
        if (status != FIM_OK) {
            return status;
        }
        if (value != NULL) {
            if (fim_algorithm_from_name(value, &args->algorithm) != FIM_OK) {
                return usage_error(error, "unknown algorithm", value);
            }
            continue;
        }
        status = option_value(argc, argv, &i, "-e", "--exclude", &value, error);
        if (status != FIM_OK) {
            return status;
        }
        if (value == NULL) {
            return usage_error(error, "unknown option", arg);
        }
        status = fim_exclude_check(value);
        if (status != FIM_OK) {
            return status == FIM_ERR_USAGE ? usage_error(error, "invalid exclusion pattern", value)
                                           : status;
        }
        args->excludes[args->exclude_count++] = value;
    }

    if (args->file_count == 0) {
        return usage_error(error, "no files given", NULL);
    }
    return FIM_OK;
}

fim_status fim_args_parse(int argc, char **argv, fim_args *args, fim_args_error *error) {
    *args = (fim_args){.command = FIM_COMMAND_HELP, .algorithm = FIM_ALG_DEFAULT};
    *error = (fim_args_error){0};

    if (argc < 2) {
        return usage_error(error, "no command given", NULL);
    }
    fim_status status = parse_command(argv[1], args, error);
    if (status != FIM_OK) {
        return status;
    }
    if (args->command != FIM_COMMAND_HASH) {
        return argc > 2 ? usage_error(error, "unexpected argument", argv[2]) : FIM_OK;
    }

    args->files = calloc((size_t)argc, sizeof *args->files);
    args->excludes = calloc((size_t)argc, sizeof *args->excludes);
    if (args->files == NULL || args->excludes == NULL) {
        fim_args_free(args);
        return FIM_ERR_NO_MEMORY;
    }
    status = parse_hash(argc, argv, args, error);
    if (status != FIM_OK) {
        fim_args_free(args);
    }
    return status;
}

void fim_args_free(fim_args *args) {
    free(args->files);
    args->files = NULL;
    args->file_count = 0;
    free(args->excludes);
    args->excludes = NULL;
    args->exclude_count = 0;
}
