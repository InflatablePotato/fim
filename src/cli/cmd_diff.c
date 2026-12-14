/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "baseline/compare.h"
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "cli/report_file.h"
#include "core/exclude.h"
#include "core/interrupt.h"
#include "reporting/report.h"

/* One of the two baselines, with what is needed to tell what it can contain. */
typedef struct {
    const fim_baseline *baseline;
    fim_exclude *exclude;
    bool links_not_entered;  /* the other one followed links to directories, and this one did not */
    bool mounts_not_entered; /* the same for other filesystems */
} diff_side;

static int compare_names(const void *left, const void *right) {
    return strcmp(*(const char *const *)left, *(const char *const *)right);
}

/* Returns a sorted array of the same strings without duplicates, or NULL. */
static const char **sort_names(char *const *names, size_t count, size_t *unique) {
    const char **sorted = calloc(count + 1, sizeof *sorted);
    *unique = 0;
    if (sorted == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        sorted[i] = names[i];
    }
    qsort(sorted, count, sizeof *sorted, compare_names);
    for (size_t i = 0; i < count; i++) {
        if (*unique == 0 || strcmp(sorted[*unique - 1], sorted[i]) != 0) {
            sorted[(*unique)++] = sorted[i];
        }
    }
    return sorted;
}

/* Adds name to the list if two sets of strings differ. Their order has no meaning. */
static fim_status compare_sets(char *const *a, size_t a_count, char *const *b, size_t b_count,
                               const char *name, fim_text_list *differ) {
    size_t x_count = 0;
    size_t y_count = 0;
    const char **x = sort_names(a, a_count, &x_count);
    const char **y = sort_names(b, b_count, &y_count);
    fim_status status = x == NULL || y == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    if (status == FIM_OK) {
        bool same = x_count == y_count;
        for (size_t i = 0; same && i < x_count; i++) {
            same = strcmp(x[i], y[i]) == 0;
        }
        status = same ? FIM_OK : fim_text_list_add(differ, name);
    }
    free(y);
    free(x);
    return status;
}

/* Names everything that can make the baselines contain different files or fields. */
static fim_status compare_options(const fim_baseline *old, const fim_baseline *new,
                                  fim_text_list *differ) {
    const fim_baseline_options *a = &old->options;
    const fim_baseline_options *b = &new->options;
    fim_status status =
        old->algorithm == new->algorithm ? FIM_OK : fim_text_list_add(differ, "algorithm");
    if (status == FIM_OK) {
        status = compare_sets(a->exclude, a->exclude_count, b->exclude, b->exclude_count, "exclude",
                              differ);
    }
    if (status == FIM_OK) {
        status = compare_sets(a->exclude_files, a->exclude_file_count, b->exclude_files,
                              b->exclude_file_count, "exclude_files", differ);
    }
    const struct {
        bool differs;
        const char *name;
    } others[] = {{a->exclude_icase != b->exclude_icase && a->exclude_count + b->exclude_count > 0,
                   "exclude_icase"},
                  {a->follow_symlinks != b->follow_symlinks, "follow_symlinks"},
                  {a->cross_mounts != b->cross_mounts, "cross_mounts"},
                  {a->include_offline != b->include_offline, "include_offline"},
                  {a->max_depth != b->max_depth, "max_depth"}};
    for (size_t i = 0; status == FIM_OK && i < sizeof others / sizeof others[0]; i++) {
        status = others[i].differs ? fim_text_list_add(differ, others[i].name) : FIM_OK;
    }
    return status == FIM_OK ? compare_sets(a->xattr_names, a->xattr_name_count, b->xattr_names,
                                           b->xattr_name_count, "xattr_names", differ)
                            : status;
}

/* The position of the first entry whose path is not before the given one. */
static size_t find_entry(const fim_baseline *baseline, const char *path) {
    size_t low = 0;
    size_t high = baseline->entry_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (strcmp(baseline->entries[middle].path, path) < 0) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    return low;
}

/*
 * Tells whether the side may not have entered this directory, because of an option that the other
 * has. path has room for one more character, and is changed for a moment.
 */
static bool is_not_entered(const diff_side *side, char *path) {
    const fim_baseline *baseline = side->baseline;
    size_t found = find_entry(baseline, path);
    if (found == baseline->entry_count || strcmp(baseline->entries[found].path, path) != 0) {
        return false;
    }
    if (baseline->entries[found].type == FIM_TYPE_SYMLINK) {
        return side->links_not_entered;
    }
    if (baseline->entries[found].type != FIM_TYPE_DIRECTORY || !side->mounts_not_entered) {
        return false;
    }
    /* A baseline does not say where another filesystem begins, but nothing is listed there. */
    size_t length = strlen(path);
    path[length] = '/';
    char after = path[length + 1];
    path[length + 1] = '\0';
    size_t inside = find_entry(baseline, path);
    bool empty = inside == baseline->entry_count ||
                 strncmp(baseline->entries[inside].path, path, length + 1) != 0;
    path[length + 1] = after;
    path[length] = '\0';
    return empty;
}

/* Tells whether the side would have an entry for this path if the object had existed. */
static fim_status covers(const diff_side *side, const fim_entry *entry, bool *covered) {
    const fim_baseline_options *options = &side->baseline->options;
    for (size_t i = 0; i < options->exclude_file_count; i++) {
        if (entry->type == FIM_TYPE_REGULAR &&
            strcmp(options->exclude_files[i], entry->path) == 0) {
            *covered = false;
            return FIM_OK;
        }
    }
    char *path;
    fim_status status = fim_copy_text(entry->path, &path);
    if (status != FIM_OK) {
        return status;
    }
    *covered = !fim_exclude_matches_below(side->exclude, path, entry->type == FIM_TYPE_DIRECTORY);
    uint32_t depth = 1;
    for (char *slash = strchr(path, '/'); *covered && slash != NULL;
         slash = strchr(slash + 1, '/')) {
        depth++;
        *slash = '\0';
        *covered =
            (options->max_depth == 0 || depth <= options->max_depth) && !is_not_entered(side, path);
        *slash = '/';
    }
    free(path);
    return FIM_OK;
}

typedef struct {
    diff_side old;
    diff_side new;
    fim_status status; /* of the callback that cannot return one */
} diff_run;

static bool is_covered_by_new(void *context, const fim_entry *old) {
    diff_run *run = context;
    bool covered = true;
    fim_status status = covers(&run->new, old, &covered);
    run->status = run->status == FIM_OK ? status : run->status;
    return covered;
}

static fim_status copy_record(void *context, bool read_content, fim_entry *entry) {
    (void)read_content; /* nothing is read again */
    return fim_entry_copy(context, entry);
}

static fim_status compare_entries(diff_run *run, fim_comparison *comparison) {
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < run->new.baseline->entry_count; i++) {
        fim_entry *entry = &run->new.baseline->entries[i];
        bool covered = true;
        status = fim_interrupted() ? FIM_ERR_INTERRUPTED : covers(&run->old, entry, &covered);
        if (status == FIM_OK) {
            status = fim_compare_next(comparison, &(fim_compare_object){.path = entry->path,
                                                                        .type = entry->type,
                                                                        .not_covered = !covered,
                                                                        .record = copy_record,
                                                                        .context = entry});
        }
    }
    if (status == FIM_OK) {
        status = fim_compare_finish(comparison);
    }
    return status == FIM_OK ? run->status : status;
}

static fim_status describe_diff(const fim_args *args, const fim_signature_info *signatures,
                                const fim_baseline *old, const fim_baseline *new,
                                fim_report *report) {
    fim_status status = fim_report_start(report, args->files[0], &signatures[0], old);
    if (status == FIM_OK) {
        status = fim_copy_text(args->files[1], &report->new.file);
    }
    report->is_diff = true;
    report->new.baseline = new;
    report->new.signature = signatures[1];
    report->platform = new->platform;
    report->includes_unchanged = args->format == FIM_FORMAT_JSON || args->verbose;
    report->other_platform = old->platform != new->platform;
    report->different_algorithms = old->algorithm != new->algorithm;
    return status == FIM_OK ? compare_options(old, new, &report->options_differ) : status;
}

static fim_status make_side(const fim_baseline *baseline, const fim_baseline *other,
                            diff_side *side) {
    const fim_baseline_options *options = &baseline->options;
    side->baseline = baseline;
    side->links_not_entered = other->options.follow_symlinks && !options->follow_symlinks;
    side->mounts_not_entered = other->options.cross_mounts && !options->cross_mounts;
    return fim_exclude_new((const char *const *)options->exclude, options->exclude_count,
                           options->exclude_icase, &side->exclude);
}

static int compare_baselines(const fim_args *args, const fim_signature_info *signatures,
                             const fim_baseline *old, const fim_baseline *new,
                             fim_output *report_file) {
    fim_report report;
    diff_run run = {.status = FIM_OK};
    fim_comparison *comparison = NULL;
    fim_status status = describe_diff(args, signatures, old, new, &report);
    if (status == FIM_OK) {
        status = make_side(old, new, &run.old);
    }
    if (status == FIM_OK) {
        status = make_side(new, old, &run.new);
    }
    if (status == FIM_OK) {
        fim_compare_options options = {.baseline = old,
                                       .platform = new->platform,
                                       .xattr_names = (const char *const *)new->options.xattr_names,
                                       .xattr_name_count = new->options.xattr_name_count,
                                       .keep_unchanged = report.includes_unchanged,
                                       .ignore_content = report.different_algorithms,
                                       .incomplete = report.options_differ.count > 0,
                                       .is_covered = is_covered_by_new,
                                       .context = &run};
        status = fim_compare_new(&options, &comparison);
    }
    if (status == FIM_OK) {
        status = fim_print_report_start(args, &report);
    }
    if (status == FIM_OK) {
        status = compare_entries(&run, comparison);
    }
    if (status == FIM_OK) {
        status = fim_report_finish(&report, comparison);
    }
    int exit_code;
    if (status == FIM_OK) {
        exit_code = fim_complete_report(args, &report, report_file);
    } else {
        fim_print_message(status == FIM_ERR_IO ? "standard output" : NULL,
                          fim_status_message(status));
        exit_code = fim_status_exit_code(status);
    }
    fim_compare_free(comparison);
    fim_exclude_free(run.new.exclude);
    fim_exclude_free(run.old.exclude);
    fim_report_free(&report);
    return exit_code;
}

/* Verifies both files before anything in either is looked at. */
static int read_files(const fim_args *args, fim_baseline_file files[2]) {
    fim_key *key;
    int exit_code = fim_load_public_key(args->pubkey, &key);
    for (size_t i = 0; exit_code == FIM_EXIT_OK && i < 2; i++) {
        exit_code = fim_read_baseline(args->files[i], key, &files[i]);
    }
    fim_key_free(key);
    return exit_code;
}

int fim_run_diff(const fim_args *args) {
    fim_baseline_file files[2] = {{0}};
    fim_signature_info signatures[2];
    fim_baseline baselines[2] = {{0}};
    int exit_code = read_files(args, files);
    for (size_t i = 0; i < 2; i++) {
        signatures[i] = files[i].signature;
        if (exit_code == FIM_EXIT_OK) {
            exit_code = fim_parse_baseline(&files[i], &baselines[i]);
        }
        fim_baseline_file_free(&files[i]);
    }
    if (exit_code == FIM_EXIT_OK) {
        fim_output *report_file;
        exit_code = fim_open_report_file(args, args->files, 2, &report_file);
        if (exit_code == FIM_EXIT_OK) {
            exit_code =
                compare_baselines(args, signatures, &baselines[0], &baselines[1], report_file);
        }
        fim_output_close(report_file);
    }
    fim_baseline_free(&baselines[1]);
    fim_baseline_free(&baselines[0]);
    return exit_code;
}
