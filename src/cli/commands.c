#include "cli/commands.h"

#include <stdio.h>
#include <stdlib.h>

#include "cli/args.h"
#include "cli/output.h"
#include "core/exclude.h"
#include "core/hash_file.h"
#include "core/path.h"
#include "core/status.h"
#include "core/walk.h"
#include "crypto/digest.h"
#include "fs/fs.h"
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
    "      --include-offline    Read cloud placeholders, which downloads them (Windows)\n"
    "\n"
    "Exclusion patterns work as in .gitignore, except that \"!\" is not supported.\n"
    "\n"
    "Exit codes: 0 success, 2 invalid usage, 3 file or I/O error\n";

/* The label of a result from spec section 4.3, for those that are not plain errors. */
static const char *status_label(fim_status status) {
    switch (status) {
    case FIM_ERR_CHANGED:
    case FIM_ERR_MAY_HAVE_CHANGED:
        return "[CHG] ";
    case FIM_ERR_OFFLINE:
        return "[SKIP] ";
    default:
        return "";
    }
}

/* Errors on standard error itself have nowhere to be reported, so they are ignored. */
static void print_error(const char *name, fim_status status) {
    char *escaped;
    if (fim_escape_name(name, &escaped) == FIM_OK) {
        (void)fprintf(stderr, "fim: %s%s: %s\n", status_label(status), escaped,
                      fim_status_message(status));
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

typedef struct {
    const fim_args *args;
    const char *operand; /* the path on the command line that is being hashed */
    bool printed;        /* a block has been printed, so the next needs a blank line */
    int exit_code;
} hash_run;

/*
 * Prints the first line of a block. target is NULL if the object is not a link. Errors go to the
 * stream's error flag, which flush_stdout checks.
 */
static fim_status print_name(hash_run *run, const char *name, const char *target) {
    char *shown_name = NULL;
    char *shown_target = NULL;
    fim_status status = fim_escape_name(name, &shown_name);
    if (status == FIM_OK && target != NULL) {
        status = fim_escape_name(target, &shown_target);
    }
    if (status == FIM_OK) {
        (void)printf("%sFile:      %s%s%s\n", run->printed ? "\n" : "", shown_name,
                     shown_target != NULL ? " -> " : "", shown_target != NULL ? shown_target : "");
        run->printed = true;
    }
    free(shown_target);
    free(shown_name);
    return status;
}

/*
 * Finds what to show after "->". For a followed link this is the path of the open object, never
 * the text of the link, so that it always names what was hashed. *target may become NULL.
 */
static fim_status get_target(const fim_node *node, const char **target, char **allocated) {
    *allocated = NULL;
    *target = node->link_target;
    if (!node->followed_link) {
        return FIM_OK;
    }
    fim_status status = node->is_open ? fim_fs_handle_path(node, allocated) : FIM_OK;
    *target = *allocated != NULL ? *allocated : "(path unavailable)";
    return status;
}

static fim_status print_file(hash_run *run, const char *name, fim_node *node) {
    fim_algorithm algorithm = run->args->algorithm;
    char digest[FIM_DIGEST_TEXT_SIZE];
    fim_status status = fim_hash_node(node, algorithm, digest);
    if (status != FIM_OK) {
        return status;
    }
    const char *target;
    char *allocated;
    status = get_target(node, &target, &allocated);
    if (status == FIM_OK) {
        status = print_name(run, name, target);
    }
    if (status == FIM_OK) {
        (void)printf("Algorithm: %s\nDigest:    %s\n", fim_algorithm_label(algorithm), digest);
    }
    free(allocated);
    return status;
}

/* Prints an object that has no digest, so that nothing in a directory is left out silently. */
static fim_status print_type(hash_run *run, const char *name, const fim_node *node,
                             const char *type) {
    const char *target;
    char *allocated;
    fim_status status = get_target(node, &target, &allocated);
    if (status == FIM_OK) {
        status = print_name(run, name, target);
    }
    if (status == FIM_OK) {
        (void)printf("Type:      %s\n", type);
    }
    free(allocated);
    return status;
}

static fim_status print_object(hash_run *run, const char *name, const fim_walk_entry *entry) {
    if (entry->status != FIM_OK) {
        return entry->status;
    }
    fim_node *node = entry->node;
    switch (node->metadata.type) {
    case FIM_TYPE_REGULAR:
        return print_file(run, name, node);
    case FIM_TYPE_DIRECTORY:
        if (entry->not_entered) {
            return print_type(run, name, node, "directory on another filesystem (not entered)");
        }
        return node->followed_link
                   ? print_type(run, name, node, "symbolic link to a directory (followed)")
                   : FIM_OK;
    case FIM_TYPE_SYMLINK:
        return print_type(run, name, node, "symbolic link (not followed)");
    case FIM_TYPE_FIFO:
        return print_type(run, name, node, "FIFO (not read)");
    case FIM_TYPE_SOCKET:
        return print_type(run, name, node, "socket (not read)");
    case FIM_TYPE_CHAR_DEVICE:
        return print_type(run, name, node, "character device (not read)");
    case FIM_TYPE_BLOCK_DEVICE:
        return print_type(run, name, node, "block device (not read)");
    case FIM_TYPE_OTHER:
        break;
    }
    return print_type(run, name, node, "special file (not read)");
}

static void report_error(hash_run *run, const char *name, fim_status status) {
    print_error(name, status);
    run->exit_code = fim_status_exit_code(status);
}

/* Reports one object. Fails only if standard output does, which ends the command. */
static fim_status hash_entry(void *context, const fim_walk_entry *entry) {
    hash_run *run = context;
    char *joined = NULL;
    const char *name = run->operand;
    fim_status status = FIM_OK;
    if (entry->path[0] != '\0') {
        status = fim_path_join(run->operand, entry->path, &joined);
        name = status == FIM_OK ? joined : entry->path;
    }
    if (status == FIM_OK) {
        status = print_object(run, name, entry);
    }
    if (status == FIM_ERR_OFFLINE && entry->path[0] != '\0') {
        print_error(name, status); /* skipped by design, like a link; but see check_operand */
    } else if (status != FIM_OK) {
        report_error(run, name, status);
    }
    free(joined);
    return flush_stdout();
}

/* Unlike inside a directory, anything named by the user that has no digest is an error. */
static fim_status check_operand(const fim_node *node) {
    switch (node->metadata.type) {
    case FIM_TYPE_REGULAR:
    case FIM_TYPE_DIRECTORY:
        return FIM_OK;
    case FIM_TYPE_SYMLINK:
        return FIM_ERR_IS_SYMLINK;
    default:
        return FIM_ERR_SPECIAL_FILE;
    }
}

static fim_status hash_operand(hash_run *run, const fim_walk_options *options) {
    fim_node node;
    fim_walk_entry entry = {.path = ""};
    entry.status = fim_fs_open_at(NULL, run->operand, &options->open, &node);
    bool opened = entry.status == FIM_OK;
    if (opened) {
        entry.status = check_operand(&node);
        entry.node = &node;
    }
    fim_status status = hash_entry(run, &entry);
    if (status == FIM_OK && entry.status == FIM_OK && node.metadata.type == FIM_TYPE_DIRECTORY) {
        status = fim_walk(&node, options, hash_entry, run);
    }
    if (opened) {
        (void)fim_fs_close(&node); /* only read from, so nothing can be lost */
    }
    return status;
}

static int run_hash(const fim_args *args) {
    fim_exclude *exclude;
    fim_status status =
        fim_exclude_new(args->excludes, args->exclude_count, args->exclude_ignore_case, &exclude);
    if (status != FIM_OK) {
        print_error("exclusion patterns", status);
        return fim_status_exit_code(status);
    }
    fim_walk_options options = {.open = {.follow_symlinks = args->follow_symlinks,
                                         .include_offline = args->include_offline},
                                .cross_mounts = args->cross_mounts,
                                .exclude = exclude};
    hash_run run = {.args = args, .exit_code = FIM_EXIT_OK};

    for (size_t i = 0; status == FIM_OK && i < args->file_count; i++) {
        run.operand = args->files[i];
        status = hash_operand(&run, &options);
        if (status != FIM_OK) {
            report_error(&run, status == FIM_ERR_NO_MEMORY ? run.operand : "standard output",
                         status);
        }
    }
    fim_exclude_free(exclude);
    return run.exit_code;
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
