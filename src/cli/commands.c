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
    "  fim hash [options] [--] <path>...             Print digests of files and directory "
    "contents\n"
    "  fim init [options] -o <file> [--] <dir>       Record a directory in a baseline\n"
    "  fim scan [options] -b <baseline>              Compare the directory with its baseline\n"
    "  fim info <baseline>                           Show what a baseline contains\n"
    "  fim algorithms                                List supported algorithms\n"
    "  fim --version                                 Print the version\n"
    "  fim --help                                    Print this help\n"
    "\n"
    "Options for hash and init:\n"
    "  -a, --algorithm <name>   Hash algorithm (default: sha256)\n"
    "  -e, --exclude <pattern>  Skip matching paths inside directories; repeatable\n"
    "      --exclude-icase      Ignore case in exclusion patterns (ASCII letters only)\n"
    "      --follow-symlinks    Follow symbolic links instead of reporting them\n"
    "      --cross-mounts       Enter directories on other filesystems\n"
    "      --max-depth <n>      Enter directories only to this depth; 1 is the directory itself\n"
    "      --include-offline    Read cloud placeholders, which downloads them (Windows)\n"
    "\n"
    "Options for init:\n"
    "  -o, --output <file>      Where to write the baseline (required)\n"
    "      --force              Replace an existing file\n"
    "\n"
    "Options for scan:\n"
    "  -b, --baseline <file>    The baseline to compare with (required)\n"
    "      --target <dir>       Scan this directory instead of the one in the baseline\n"
    "  -e, --exclude <pattern>  Also skip these paths; if any match, the scan is incomplete\n"
    "      --exclude-icase      Ignore case in those patterns\n"
    "  -a, --algorithm <name>   Fail unless the baseline uses this algorithm\n"
    "The other settings of a scan are those that the baseline was made with.\n"
    "\n"
    "Exclusion patterns work as in .gitignore, except that \"!\" is not supported.\n"
    "On Windows, other programs cannot write to, rename or delete a file while it is being "
    "hashed.\n"
    "\n"
    "Exit codes: 0 success or no differences, 1 differences found, 2 invalid usage,\n"
    "            3 file or I/O error, or not everything was checked, 4 invalid baseline\n";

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
        (void)printf("%-8s  %s%s\n", fim_algorithm_name(algorithm), fim_algorithm_label(algorithm),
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
    case FIM_COMMAND_INIT:
        exit_code = fim_run_init(&args);
        break;
    case FIM_COMMAND_SCAN:
        exit_code = fim_run_scan(&args);
        break;
    case FIM_COMMAND_INFO:
        exit_code = fim_run_info(&args);
        break;
    case FIM_COMMAND_VERIFY:
        exit_code = fim_run_verify(&args);
        break;
    case FIM_COMMAND_DIFF:
        exit_code = fim_run_diff(&args);
        break;
    case FIM_COMMAND_EXPORT:
        exit_code = fim_run_export(&args);
        break;
    }
    if (status != FIM_OK) {
        fim_print_error("standard output", status);
        exit_code = fim_status_exit_code(status);
    }

    fim_args_free(&args);
    return exit_code;
}
