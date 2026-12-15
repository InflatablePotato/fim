/* SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/record.h"
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "cli/terminal.h"
#include "core/clock.h"
#include "core/exclude.h"
#include "core/interrupt.h"
#include "core/path.h"
#include "core/walk.h"
#include "crypto/random.h"
#include "reporting/text.h"
#include "version.h"

typedef struct {
    fim_baseline *baseline;
    const fim_walk_options *options;
    fim_hasher *hasher;
    const char *output; /* the path of the output below the root, or NULL if it is elsewhere */
    bool reported;      /* the reason for stopping has been printed */
} init_run;

/*
 * With --force the output can replace a link, which is not excluded as a regular file is. Then
 * neither the link nor, if it was followed, what it leads to will be there for the next scan.
 */
static bool will_be_replaced(const init_run *run, const char *path) {
    size_t length = run->output == NULL ? 0 : strlen(run->output);
    return length > 0 && strncmp(path, run->output, length) == 0 &&
           (path[length] == '\0' || path[length] == '/');
}

static fim_status record_entry(void *context, const fim_walk_entry *object) {
    init_run *run = context;
    if (object->path[0] == '\0') { /* the root itself cannot be listed */
        return object->status;
    }
    if (will_be_replaced(run, object->path)) {
        return FIM_OK;
    }
    bool windows = run->baseline->platform == FIM_PLATFORM_WINDOWS;
    fim_status status = fim_path_validate(object->path, strlen(object->path), windows);
    fim_entry entry = {0};
    if (status == FIM_OK) {
        status = fim_record_object(run->hasher, object, &run->options->open,
                                   run->baseline->algorithm, true, &entry);
    }
    if (status != FIM_OK) {
        fim_entry_free(&entry);
        if (status != FIM_ERR_INTERRUPTED) {
            fim_print_error(object->path, status);
            run->reported = true;
        }
        return status;
    }
    if (entry.status == FIM_ENTRY_ERROR) {
        fim_print_error(object->path, entry.error);
    } else if (entry.status == FIM_ENTRY_SKIPPED) {
        fim_print_error(object->path,
                        entry.reason == FIM_SKIP_PLACEHOLDER ? FIM_ERR_OFFLINE : FIM_ERR_PSEUDO_FS);
    }
    return fim_baseline_append(run->baseline, &entry);
}

/*
 * Finds the path of a directory relative to the root, with "/" separators. Both are absolute paths
 * of open handles; directory is changed. Returns NULL if it is not the root or below it.
 */
static const char *path_inside(char *directory, const char *root) {
    bool windows = fim_fs_platform() == FIM_PLATFORM_WINDOWS;
    size_t length = strlen(root);
    if (strncmp(directory, root, length) != 0) {
        return NULL;
    }
    char *rest = directory + length;
    for (char *c = rest; windows && *c != '\0'; c++) {
        *c = *c == '\\' ? '/' : *c;
    }
    char last = length > 0 ? root[length - 1] : '\0';
    if (*rest == '\0' || last == '/' || (windows && last == '\\')) {
        return rest; /* the root itself, or inside a root such as "/" that ends in a separator */
    }
    return *rest == '/' ? rest + 1 : NULL;
}

/* The baseline and the signature that "fim sign" will put next to it. */
enum { OWN_FILE_COUNT = 2 };

/*
 * If the output is inside the root, excludes the files that FIM itself writes there, or every scan
 * would report them. They are recorded, so nothing is hidden silently, and excluded only while they
 * are regular files, so that nobody can hide a directory there. Returns FIM_ERR_INVALID_PATH if the
 * format cannot store their paths.
 */
static fim_status exclude_own_files(const fim_output *output, const char *root,
                                    fim_baseline_options *options) {
    static const char *const suffixes[OWN_FILE_COUNT] = {"", ".sig"};
    char *directory;
    fim_status status = fim_fs_handle_path(fim_output_directory(output), &directory);
    if (status != FIM_OK) {
        return status;
    }
    if (directory == NULL) { /* whether it is inside cannot be decided */
        return FIM_ERR_IO;
    }
    const char *inside = path_inside(directory, root);
    char *name = NULL;
    char *path = NULL;
    if (inside != NULL) {
        status = fim_output_name(output, &name);
        if (status == FIM_OK) {
            status = fim_path_join(inside, name, &path);
        }
        if (status == FIM_OK && !fim_path_is_text(path)) {
            status = FIM_ERR_INVALID_PATH;
        }
        if (status == FIM_OK) {
            options->exclude_files = calloc(OWN_FILE_COUNT, sizeof *options->exclude_files);
            status = options->exclude_files == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
        }
        for (size_t i = 0; status == FIM_OK && i < OWN_FILE_COUNT; i++) {
            size_t size = strlen(path) + strlen(suffixes[i]) + 1;
            char *own = malloc(size);
            if (own == NULL) {
                status = FIM_ERR_NO_MEMORY;
            } else {
                (void)snprintf(own, size, "%s%s", path, suffixes[i]);
                options->exclude_files[options->exclude_file_count++] = own;
            }
        }
    }
    free(path);
    free(name);
    free(directory);
    return status;
}

static fim_status copy_xattr_names(fim_baseline_options *options) {
    size_t count;
    const char *const *names = fim_fs_xattr_names(&count);
    if (count == 0) {
        return FIM_OK;
    }
    options->xattr_names = calloc(count, sizeof *options->xattr_names);
    fim_status status = options->xattr_names == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < count; i++) {
        status = fim_copy_text(names[i], &options->xattr_names[i]);
        options->xattr_name_count += status == FIM_OK ? 1 : 0;
    }
    return status;
}

/* Fills in everything but the entries. */
static fim_status make_header(const fim_args *args, const char *root, const fim_output *output,
                              fim_baseline *baseline) {
    char id[FIM_UUID_TEXT_SIZE];
    char created[FIM_TIME_TEXT_SIZE];
    fim_status status = fim_random_uuid(id);
    if (status == FIM_OK && !fim_time_format(fim_clock_now(), created)) {
        status = FIM_ERR_IO;
    }
    if (status == FIM_OK) {
        status = fim_copy_text(FIM_VERSION, &baseline->fim_version);
    }
    if (status == FIM_OK) {
        status = fim_copy_text(id, &baseline->id);
    }
    if (status == FIM_OK) {
        status = fim_copy_text(created, &baseline->created);
    }
    if (status == FIM_OK) {
        status = fim_copy_host_name(&baseline->host);
    }
    if (status == FIM_OK) {
        status = fim_copy_text(root, &baseline->root);
    }
    baseline->platform = fim_fs_platform();
    baseline->algorithm = args->algorithm;

    fim_baseline_options *options = &baseline->options;
    options->exclude_icase = args->exclude_ignore_case;
    options->follow_symlinks = args->follow_symlinks;
    options->cross_mounts = args->cross_mounts;
    options->include_offline = args->include_offline;
    options->max_depth = args->max_depth;
    if (status == FIM_OK && args->exclude_count > 0) {
        options->exclude = calloc(args->exclude_count, sizeof *options->exclude);
        status = options->exclude == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    }
    for (size_t i = 0; status == FIM_OK && i < args->exclude_count; i++) {
        status = fim_copy_text(args->excludes[i], &options->exclude[i]);
        if (status == FIM_OK) {
            options->exclude_count++;
        }
    }
    if (status == FIM_OK) {
        status = copy_xattr_names(options);
    }
    return status == FIM_OK ? exclude_own_files(output, root, options) : status;
}

static fim_status write_baseline(const fim_baseline *baseline, fim_output *output) {
    char *text;
    size_t size;
    fim_status status = fim_baseline_write(baseline, &text, &size);
    if (status == FIM_OK) {
        status = fim_interrupted() ? FIM_ERR_INTERRUPTED : fim_output_commit(output, text, size);
    }
    free(text);
    return status;
}

static fim_status print_summary(const fim_args *args, const fim_baseline *baseline) {
    const fim_baseline_counts *counts = &baseline->counts;
    uint64_t hashed = counts->hashed;
    uint64_t skipped = counts->skipped[FIM_SKIP_PLACEHOLDER] + counts->skipped[FIM_SKIP_PSEUDO_FS];
    if (!args->quiet) {
        (void)printf("%-13s%" PRIu64 "\n", "Files found:", hashed + skipped + counts->errors);
        (void)printf("%-13s%" PRIu64 "\n", "Hashed:", hashed);
    }
    if (!args->quiet || counts->errors > 0) {
        (void)printf("%-13s%" PRIu64 "\n", "Errors:", counts->errors);
    }
    if (!args->quiet || skipped > 0) { /* quiet or not, what has no digest is never hidden */
        (void)printf("%-13s%" PRIu64 " (placeholder %" PRIu64 ", pseudo-filesystem %" PRIu64 ")\n",
                     "Skipped:", skipped, counts->skipped[FIM_SKIP_PLACEHOLDER],
                     counts->skipped[FIM_SKIP_PSEUDO_FS]);
    }
    (void)printf("%-13s%s written to ",
                 "Result:", counts->errors == 0 ? "complete baseline" : "PARTIAL baseline");
    fim_status status = fim_print_text(args->output);
    (void)printf("\n%-13s%s\n", "Baseline ID:", baseline->id);
    return status == FIM_OK ? fim_flush_stdout() : status;
}

/* Everything after the root and the output have been opened. */
static int create_baseline(const fim_args *args, const fim_node *root, const char *absolute,
                           fim_walk_options *options, fim_output *output) {
    fim_baseline baseline = {0};
    fim_exclude *exclude = NULL;
    init_run run = {.baseline = &baseline, .options = options};
    const char *subject = args->output; /* what an error is about */
    fim_status status = make_header(args, absolute, output, &baseline);
    if (status == FIM_ERR_INVALID_PATH) {
        fim_print_message(subject, "a baseline inside the directory that it describes must have a "
                                   "path that is valid Unicode");
        run.reported = true;
    }
    if (status == FIM_OK) {
        /* The patterns as recorded, so that init and scan cannot differ. */
        status = fim_exclude_new((const char *const *)baseline.options.exclude,
                                 baseline.options.exclude_count, baseline.options.exclude_icase,
                                 &exclude);
        options->exclude = exclude;
        options->exclude_files = (const char *const *)baseline.options.exclude_files;
        options->exclude_file_count = baseline.options.exclude_file_count;
        run.output = options->exclude_file_count > 0 ? options->exclude_files[0] : NULL;
    }
    if (status == FIM_OK) {
        subject = "standard output";
        fim_buffer header = {0};
        if (args->quiet) {
            fim_text_active_exclusions(&header, &baseline.options);
        } else {
            fim_buffer_add(&header, "Creating baseline...\n");
            fim_text_field(&header, "Target:", absolute);
            fim_text_field(&header, "Algorithm:", fim_algorithm_label(baseline.algorithm));
            fim_text_options(&header, &baseline.options);
        }
        status = fim_buffer_print(&header);
    }
    if (status == FIM_OK) {
        status = fim_hasher_new(&run.hasher);
    }
    if (status == FIM_OK) {
        subject = args->files[0];
        fim_progress_start(args);
        status = fim_walk(root, options, record_entry, &run);
        fim_progress_stop();
    }
    if (status == FIM_OK) {
        subject = args->output;
        status = write_baseline(&baseline, output);
    }
    if (status == FIM_OK) {
        subject = "standard output";
        status = print_summary(args, &baseline);
    }
    uint64_t errors = baseline.counts.errors;
    options->exclude = NULL; /* these belong to the baseline, or are freed here */
    options->exclude_files = NULL;
    options->exclude_file_count = 0;
    fim_hasher_free(run.hasher);
    fim_exclude_free(exclude);
    fim_baseline_free(&baseline);
    if (status != FIM_OK) {
        if (!run.reported) {
            fim_print_message(status == FIM_ERR_INTERRUPTED ? NULL : subject,
                              fim_status_message(status));
        }
        return fim_status_exit_code(status);
    }
    return errors > 0 ? FIM_EXIT_IO : FIM_EXIT_OK;
}

int fim_run_init(const fim_args *args) {
    for (size_t i = 0; i < args->exclude_count; i++) {
        if (!fim_path_is_text(args->excludes[i])) { /* the format has no way to store it */
            fim_print_message(args->excludes[i], "exclusion pattern is not valid Unicode");
            return FIM_EXIT_USAGE;
        }
    }
    fim_output *output;
    fim_status status = fim_output_open(args->output, args->force, FIM_OUTPUT_BASELINE, &output);
    if (status != FIM_OK) {
        fim_print_message(args->output, fim_status_message(status));
        return fim_status_exit_code(status);
    }

    fim_walk_options options = {.open = {.follow_symlinks = args->follow_symlinks,
                                         .include_offline = args->include_offline,
                                         .read_owner = true,
                                         .read_xattrs = true},
                                .cross_mounts = args->cross_mounts,
                                .max_depth = args->max_depth};
    fim_node root;
    char *absolute = NULL;
    int exit_code = FIM_EXIT_OK;
    status = fim_open_root(args->files[0], &options.open, &root, &absolute);
    bool opened = status == FIM_OK;
    if (status != FIM_OK) {
        fim_print_message(args->files[0], fim_status_message(status));
        exit_code = fim_status_exit_code(status);
    } else if (absolute == NULL) {
        fim_print_message(args->files[0], "the system cannot tell its absolute path");
        exit_code = FIM_EXIT_IO;
    } else if (!fim_path_is_text(absolute)) {
        fim_print_message(absolute, "a directory whose path is not valid Unicode cannot have a "
                                    "baseline");
        exit_code = FIM_EXIT_IO;
    } else {
        exit_code = create_baseline(args, &root, absolute, &options, output);
    }
    if (opened) {
        (void)fim_fs_close(&root); /* only read from, so nothing can be lost */
    }
    free(absolute);
    fim_output_close(output);
    return exit_code;
}
