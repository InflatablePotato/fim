#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/record.h"
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "core/clock.h"
#include "core/exclude.h"
#include "core/interrupt.h"
#include "core/path.h"
#include "core/walk.h"
#include "crypto/random.h"
#include "version.h"

typedef struct {
    fim_baseline *baseline;
    const fim_walk_options *options;
    bool reported; /* the reason for stopping has been printed */
} init_run;

static fim_status record_entry(void *context, const fim_walk_entry *object) {
    init_run *run = context;
    if (object->path[0] == '\0') { /* the root itself cannot be listed */
        return object->status;
    }
    bool windows = run->baseline->platform == FIM_PLATFORM_WINDOWS;
    fim_status status = fim_path_validate(object->path, strlen(object->path), windows);
    fim_entry entry = {0};
    if (status == FIM_OK) {
        status =
            fim_record_object(object, &run->options->open, run->baseline->algorithm, true, &entry);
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

static fim_status copy_host_name(char **host) {
    char *name;
    fim_status status = fim_fs_host_name(&name);
    if (status != FIM_OK) {
        return status;
    }
    /* It is only shown to people, so bytes that are not valid text can be replaced. */
    fim_path_text text;
    status = fim_path_encode(name[0] == '\0' ? "unknown" : name, false, &text);
    free(name);
    if (status == FIM_OK) {
        status = fim_copy_text(text.path != NULL ? text.path : text.path_display, host);
        fim_path_text_free(&text);
    }
    return status;
}

/* Fills in everything but the entries. */
static fim_status make_header(const fim_args *args, const char *root, fim_baseline *baseline) {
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
        status = copy_host_name(&baseline->host);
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
    return status;
}

/* Tells whether a directory is the root or below it. Both are absolute paths of open handles. */
static bool is_inside(const char *directory, const char *root) {
    size_t length = strlen(root);
    if (strncmp(directory, root, length) != 0) {
        return false;
    }
    char next = directory[length];
    char last = length > 0 ? root[length - 1] : '\0';
    return next == '\0' || next == '/' || next == '\\' || last == '/' || last == '\\';
}

static fim_status warn_if_inside(const fim_output *output, const char *root) {
    char *directory;
    fim_status status = fim_fs_handle_path(fim_output_directory(output), &directory);
    if (status == FIM_OK && directory != NULL && is_inside(directory, root)) {
        fim_print_message(NULL, "warning: the baseline is inside the directory that it describes, "
                                "so scans will report it; keep it elsewhere or exclude it");
    }
    free(directory);
    return status;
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
    uint64_t hashed = counts->by_type[FIM_TYPE_REGULAR];
    uint64_t skipped = counts->skipped[FIM_SKIP_PLACEHOLDER] + counts->skipped[FIM_SKIP_PSEUDO_FS];
    (void)printf("%-13s%" PRIu64 "\n", "Files found:", hashed + skipped + counts->errors);
    (void)printf("%-13s%" PRIu64 "\n", "Hashed:", hashed);
    (void)printf("%-13s%" PRIu64 "\n", "Errors:", counts->errors);
    (void)printf("%-13s%" PRIu64 " (placeholder %" PRIu64 ", pseudo-filesystem %" PRIu64 ")\n",
                 "Skipped:", skipped, counts->skipped[FIM_SKIP_PLACEHOLDER],
                 counts->skipped[FIM_SKIP_PSEUDO_FS]);
    (void)printf("%-13s%s written to ",
                 "Result:", counts->errors == 0 ? "complete baseline" : "PARTIAL baseline");
    fim_status status = fim_print_text(args->output);
    (void)printf("\n%-13s%s\n", "Baseline ID:", baseline->id);
    return status == FIM_OK ? fim_flush_stdout() : status;
}

/* Everything after the root and the output have been opened. */
static int create_baseline(const fim_args *args, const fim_node *root, const char *absolute,
                           const fim_walk_options *options, fim_output *output) {
    fim_baseline baseline = {0};
    init_run run = {.baseline = &baseline, .options = options};
    const char *subject = NULL; /* what an error is about */
    fim_status status = warn_if_inside(output, absolute);
    if (status == FIM_OK) {
        status = make_header(args, absolute, &baseline);
    }
    if (status == FIM_OK) {
        (void)puts("Creating baseline...");
        status = fim_print_field("Target:", absolute);
        (void)printf("%-13s%s\n", "Algorithm:", fim_algorithm_label(baseline.algorithm));
    }
    if (status == FIM_OK) {
        status = fim_print_options(&baseline.options);
    }
    if (status == FIM_OK) {
        subject = "standard output";
        status = fim_flush_stdout();
    }
    if (status == FIM_OK) {
        subject = args->files[0];
        status = fim_walk(root, options, record_entry, &run);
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
    fim_status status = fim_output_open(args->output, args->force, &output);
    if (status != FIM_OK) {
        fim_print_message(args->output, fim_status_message(status));
        return fim_status_exit_code(status);
    }

    fim_exclude *exclude = NULL;
    fim_walk_options options = {.open = {.follow_symlinks = args->follow_symlinks,
                                         .include_offline = args->include_offline,
                                         .read_owner = true},
                                .cross_mounts = args->cross_mounts,
                                .max_depth = args->max_depth};
    fim_node root;
    char *absolute = NULL;
    int exit_code = FIM_EXIT_OK;
    status = fim_open_root(args->files[0], &options.open, &root, &absolute);
    bool opened = status == FIM_OK;
    if (status == FIM_OK) {
        status = fim_exclude_new(args->excludes, args->exclude_count, args->exclude_ignore_case,
                                 &exclude);
        options.exclude = exclude;
    }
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
    fim_exclude_free(exclude);
    free(absolute);
    fim_output_close(output);
    return exit_code;
}
