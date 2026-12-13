#include "cli/commands.h"

#include <stdio.h>
#include <stdlib.h>

#include "cli/args.h"
#include "cli/output.h"
#include "core/hash_file.h"
#include "core/status.h"
#include "crypto/digest.h"
#include "fs/fs.h"
#include "version.h"

static const char usage_text[] = "Usage:\n"
                                 "  fim hash [options] [--] <file>...   Print digests of files\n"
                                 "  fim algorithms                      List supported algorithms\n"
                                 "  fim --version                       Print the version\n"
                                 "  fim --help                          Print this help\n"
                                 "\n"
                                 "Options for hash:\n"
                                 "  -a, --algorithm <name>   Hash algorithm (default: sha256)\n"
                                 "      --follow-symlinks    Hash the target of a symbolic link\n"
                                 "\n"
                                 "Exit codes: 0 success, 2 invalid usage, 3 file or I/O error\n";

/* Errors on standard error itself have nowhere to be reported, so they are ignored. */
static void print_error(const char *name, fim_status status) {
    char *escaped;
    if (fim_escape_name(name, &escaped) == FIM_OK) {
        (void)fprintf(stderr, "fim: %s: %s\n", escaped, fim_status_message(status));
        free(escaped);
    } else {
        (void)fprintf(stderr, "fim: %s\n", fim_status_message(status));
    }
}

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

/* Flushing after each result surfaces write errors, and keeps results and errors in order. */
static fim_status flush_stdout(void) {
    return fflush(stdout) == 0 && !ferror(stdout) ? FIM_OK : FIM_ERR_IO;
}

static fim_status print_algorithms(void) {
    for (int i = 0; i < FIM_ALG_COUNT; i++) {
        fim_algorithm algorithm = (fim_algorithm)i;
        (void)printf("%s  %s%s\n", fim_algorithm_name(algorithm), fim_algorithm_label(algorithm),
                     algorithm == FIM_ALG_DEFAULT ? " (default)" : "");
    }
    return flush_stdout();
}

/* Writes errors to the stream's error flag; the caller checks it with flush_stdout. */
static fim_status print_digest(const char *path, const char *target, fim_algorithm algorithm,
                               const char *digest, bool first) {
    char *shown_path = NULL;
    char *shown_target = NULL;
    fim_status status = fim_escape_name(path, &shown_path);
    if (status == FIM_OK && target != NULL) {
        status = fim_escape_name(target, &shown_target);
    }
    if (status == FIM_OK) {
        (void)printf("%sFile:      %s%s%s\nAlgorithm: %s\nDigest:    %s\n", first ? "" : "\n",
                     shown_path, shown_target != NULL ? " -> " : "",
                     shown_target != NULL ? shown_target : "", fim_algorithm_label(algorithm),
                     digest);
    }
    free(shown_target);
    free(shown_path);
    return status;
}

static int run_hash(const fim_args *args) {
    int exit_code = FIM_EXIT_OK;
    bool first = true;

    for (int i = 0; i < args->file_count; i++) {
        const char *path = args->files[i];
        char *target = NULL;
        char digest[FIM_DIGEST_TEXT_SIZE];

        fim_status status = FIM_OK;
        if (args->follow_symlinks) {
            status = fim_fs_read_link(path, &target);
        }
        if (status == FIM_OK) {
            status = fim_hash_file(path, args->algorithm, args->follow_symlinks, digest);
        }
        if (status == FIM_OK) {
            status = print_digest(path, target, args->algorithm, digest, first);
        }
        free(target);

        if (status != FIM_OK) {
            print_error(path, status);
            exit_code = fim_status_exit_code(status);
            continue;
        }
        first = false;
        status = flush_stdout();
        if (status != FIM_OK) {
            print_error("standard output", status);
            return fim_status_exit_code(status);
        }
    }
    return exit_code;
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
        status = flush_stdout();
        break;
    case FIM_COMMAND_VERSION:
        (void)puts("fim " FIM_VERSION);
        status = flush_stdout();
        break;
    case FIM_COMMAND_ALGORITHMS:
        status = print_algorithms();
        break;
    case FIM_COMMAND_HASH:
        exit_code = run_hash(&args);
        break;
    }
    if (status != FIM_OK) {
        print_error("standard output", status);
        exit_code = fim_status_exit_code(status);
    }

    fim_args_free(&args);
    return exit_code;
}
