#include "cli/args.h"

#include <stdlib.h>
#include <string.h>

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

/* If arg is "<name>=<value>", returns the value. */
static const char *inline_value(const char *arg, const char *name) {
    size_t length = strlen(name);
    return strncmp(arg, name, length) == 0 && arg[length] == '=' ? arg + length + 1 : NULL;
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
        if (strcmp(arg, "--follow-symlinks") == 0) {
            args->follow_symlinks = true;
            continue;
        }

        const char *value = inline_value(arg, "--algorithm");
        if (value == NULL) {
            if (strcmp(arg, "-a") != 0 && strcmp(arg, "--algorithm") != 0) {
                return usage_error(error, "unknown option", arg);
            }
            if (i + 1 == argc) {
                return usage_error(error, "missing value for option", arg);
            }
            value = argv[++i];
        }
        if (fim_algorithm_from_name(value, &args->algorithm) != FIM_OK) {
            return usage_error(error, "unknown algorithm", value);
        }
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
    if (args->files == NULL) {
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
}
