#include "cli/commands.h"

#include <stdio.h>
#include <stdlib.h>

#include "cli/args.h"
#include "cli/output.h"
#include "core/status.h"
#include "crypto/digest.h"
#include "version.h"

static const char usage_text[] =
    "Usage:\n"
    "  fim hash [options] [--] <path>...   Print digests of files and directory contents\n"
    "  fim algorithms                      List supported algorithms\n"
    "  fim --version                       Print the version\n"
    "  fim --help                          Print this help\n"
    "\n"
    "Options for hash:\n"
    "  -a, --algorithm <name>   Hash algorithm (default: sha256)\n"
    "  -e, --exclude <pattern>  Skip matching paths inside directories; repeatable\n"
    "      --exclude-icase      Ignore case in exclusion patterns (ASCII letters only)\n"
    "      --follow-symlinks    Follow symbolic links instead of reporting them\n"
    "      --cross-mounts       Enter directories on other filesystems\n"
    "      --max-depth <n>      Enter directories only to this depth; 1 is the directory itself\n"
    "      --include-offline    Read cloud placeholders, which downloads them (Windows)\n"
    "\n"
    "Exclusion patterns work as in .gitignore, except that \"!\" is not supported.\n"
    "\n"
    "Exit codes: 0 success, 2 invalid usage, 3 file or I/O error\n";

static int usage_failure(const fim_args_error *error) {
    char *escaped = NULL;
    if (error->subject != NULL && fim_escape_name(error->subject, &escaped) == FIM_OK) {
        (void)fprintf(stderr, "fim: %s: %s\n", error->message, escaped);
        free(escaped);
    } else {
        (void)fprintf(stderr, "fim: %s\n", error->message);
    }
    (void)fputs("Run 'fim --help' for usage.\n", stderr);
    return FIM_EXIT_USAGE;
}

static fim_status print_algorithms(void) {
    for (int i = 0; i < FIM_ALG_COUNT; i++) {
        fim_algorithm algorithm = (fim_algorithm)i;
        (void)printf("%s  %s%s\n", fim_algorithm_name(algorithm), fim_algorithm_label(algorithm),
                     algorithm == FIM_ALG_DEFAULT ? " (default)" : "");
    }
    return fim_flush_stdout();
}

int fim_run(int argc, char **argv) {
    fim_args args;
    fim_args_error error;
    fim_status status = fim_args_parse(argc, argv, &args, &error);
    if (status == FIM_ERR_USAGE) {
        return usage_failure(&error);
    }
    if (status != FIM_OK) {
        (void)fprintf(stderr, "fim: %s\n", fim_status_message(status));
        return fim_status_exit_code(status);
    }

    int exit_code = FIM_EXIT_OK;
    switch (args.command) {
    case FIM_COMMAND_HELP:
        (void)fputs(usage_text, stdout);
        status = fim_flush_stdout();
        break;
    case FIM_COMMAND_VERSION:
        (void)puts("fim " FIM_VERSION);
        status = fim_flush_stdout();
        break;
    case FIM_COMMAND_ALGORITHMS:
        status = print_algorithms();
        break;
    case FIM_COMMAND_HASH:
        exit_code = fim_run_hash(&args);
        break;
    }
    if (status != FIM_OK) {
        fim_print_error("standard output", status);
        exit_code = fim_status_exit_code(status);
    }

    fim_args_free(&args);
    return exit_code;
}
