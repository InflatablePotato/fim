#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/compare.h"
#include "baseline/record.h"
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "core/exclude.h"
#include "core/walk.h"

static const char *const result_labels[FIM_RESULT_COUNT] = {
    [FIM_RESULT_OK] = "[OK]",     [FIM_RESULT_MODIFIED] = "[MOD]", [FIM_RESULT_METADATA] = "[META]",
    [FIM_RESULT_NEW] = "[NEW]",   [FIM_RESULT_DELETED] = "[DEL]",  [FIM_RESULT_CHANGING] = "[CHG]",
    [FIM_RESULT_ERROR] = "[ERR]", [FIM_RESULT_SKIPPED] = "[SKIP]",
};

typedef struct {
    const fim_baseline *baseline;
    const fim_walk_options *options;
    fim_comparison *comparison;
    const char *subject; /* what an error is about, or NULL */
} scan_run;

static fim_status print_result(void *context, fim_result result, const char *path,
                               const char *detail) {
    scan_run *run = context;
    (void)printf("%-6s ", result_labels[result]);
    fim_status status = fim_print_text(path);
    if (detail != NULL) {
        (void)printf(" (%s)", detail);
    }
    (void)putchar('\n');
    if (status == FIM_OK) {
        status = fim_flush_stdout();
        run->subject = status == FIM_OK ? run->subject : "standard output";
    }
    return status;
}

typedef struct {
    const scan_run *run;
    const fim_walk_entry *object;
} record_request;

static fim_status record(void *context, bool read_content, fim_entry *entry) {
    const record_request *request = context;
    return fim_record_object(request->object, &request->run->options->open,
                             request->run->baseline->algorithm, read_content, entry);
}

static fim_status compare_object(void *context, const fim_walk_entry *object) {
    scan_run *run = context;
    if (object->path[0] == '\0') { /* the root itself cannot be listed */
        return object->status;
    }
    record_request request = {.run = run, .object = object};
    return fim_compare_next(run->comparison, &(fim_compare_object){.path = object->path,
                                                                   .type = object->type,
                                                                   .excluded = object->excluded,
                                                                   .limit = object->limit,
                                                                   .record = record,
                                                                   .context = &request});
}

static fim_status print_header(const fim_args *args, const fim_baseline *baseline,
                               const char *target) {
    const struct {
        const char *label;
        const char *text;
    } fields[] = {{"Baseline:", args->baseline},
                  {"ID:", baseline->id},
                  {"Created:", baseline->created},
                  {"Signature:", "not checked"}, /* signatures arrive in Milestone 5 */
                  {"Target:", target}};
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < sizeof fields / sizeof fields[0]; i++) {
        status = fim_print_field(fields[i].label, fields[i].text);
    }
    if (status == FIM_OK) {
        status = fim_print_options(&baseline->options);
    }
    (void)putchar('\n');
    return status == FIM_OK ? fim_flush_stdout() : status;
}

static int get_exit_code(const fim_compare_totals *totals) {
    if (totals->incomplete) {
        return FIM_EXIT_IO;
    }
    return totals->differences ? FIM_EXIT_DIFFERENCES : FIM_EXIT_OK;
}

static fim_status print_names(const char *const *names, size_t count) {
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < count; i++) {
        (void)fputs(i == 0 ? "" : ", ", stdout);
        status = fim_print_text(names[i]);
    }
    (void)fputs(count == 0 ? "none" : "", stdout);
    return status;
}

/* Says which attributes were not compared, because only one side collected them. */
static fim_status print_xattr_names(const fim_baseline_options *options) {
    size_t count;
    const char *const *names = fim_fs_xattr_names(&count);
    (void)fputs("Extended attributes differ: baseline ", stdout);
    fim_status status =
        print_names((const char *const *)options->xattr_names, options->xattr_name_count);
    (void)fputs("; this scan ", stdout);
    if (status == FIM_OK) {
        status = print_names(names, count);
    }
    (void)puts(". Only names in both were compared.");
    return status;
}

static fim_status print_summary(const fim_args *args, const scan_run *run) {
    const fim_compare_totals *totals = fim_compare_get_totals(run->comparison);
    static const struct {
        const char *name;
        fim_result result;
    } columns[] = {{"Unchanged", FIM_RESULT_OK},      {"Modified", FIM_RESULT_MODIFIED},
                   {"Metadata", FIM_RESULT_METADATA}, {"Created", FIM_RESULT_NEW},
                   {"Deleted", FIM_RESULT_DELETED},   {"Errors", FIM_RESULT_ERROR},
                   {"Changing", FIM_RESULT_CHANGING}, {"Skipped", FIM_RESULT_SKIPPED}};
    bool any = false;
    for (int i = FIM_RESULT_OK + 1; i < FIM_RESULT_COUNT; i++) {
        any = any || totals->results[i] > 0;
    }
    if (any) {
        (void)putchar('\n'); /* between the list and the summary */
    }
    for (size_t i = 0; i < sizeof columns / sizeof columns[0]; i++) {
        (void)printf("%s%s %" PRIu64, i == 0 ? "" : " \xC2\xB7 ", columns[i].name,
                     totals->results[columns[i].result]);
    }
    (void)printf("\nExcluded by the baseline: %" PRIu64 "\n", totals->excluded);

    fim_status status = FIM_OK;
    bool hidden = false;
    for (size_t i = 0; status == FIM_OK && i < args->exclude_count; i++) {
        uint64_t hits = fim_compare_pattern_hits(run->comparison, i);
        (void)printf("Excluded by this scan: %" PRIu64 " by ", hits);
        status = fim_print_text(args->excludes[i]);
        (void)putchar('\n');
        hidden = hidden || hits > 0;
    }
    if (hidden) {
        (void)puts("(New files inside excluded directories are not counted.)");
    }
    fim_print_no_digest(&run->baseline->counts);
    if (status == FIM_OK && totals->xattr_names_differ) {
        status = print_xattr_names(&run->baseline->options);
    }
    if (run->baseline->counts.with_streams > 0) {
        (void)printf("Not compared by this version: streams of %" PRIu64 " entries\n",
                     run->baseline->counts.with_streams);
    }
    (void)printf("Result: %s%s (exit %d)\n", totals->incomplete ? "INCOMPLETE, " : "",
                 totals->differences ? "DIFFERENCES FOUND" : "NO DIFFERENCES",
                 get_exit_code(totals));
    return status == FIM_OK ? fim_flush_stdout() : status;
}

static fim_status compare_tree(const fim_args *args, const fim_node *root, const char *target,
                               const fim_walk_options *options, scan_run *run) {
    run->subject = "standard output";
    fim_status status = print_header(args, run->baseline, target);
    if (status == FIM_OK) {
        run->subject = target;
        status = fim_walk(root, options, compare_object, run);
    }
    if (status == FIM_OK) {
        status = fim_compare_finish(run->comparison);
    }
    if (status == FIM_OK) {
        run->subject = "standard output";
        status = print_summary(args, run);
    }
    return status;
}

static int scan_root(const fim_args *args, const fim_baseline *baseline, const fim_node *root,
                     const char *target) {
    fim_exclude *exclude = NULL;
    fim_exclude *extra = NULL;
    scan_run run = {.baseline = baseline};
    fim_compare_options compare = {.baseline = baseline,
                                   .platform = fim_fs_platform(),
                                   .patterns = args->excludes,
                                   .pattern_count = args->exclude_count,
                                   .patterns_ignore_case = args->exclude_ignore_case,
                                   .handler = print_result,
                                   .context = &run};
    compare.xattr_names = fim_fs_xattr_names(&compare.xattr_name_count);
    fim_status status =
        fim_exclude_new((const char *const *)baseline->options.exclude,
                        baseline->options.exclude_count, baseline->options.exclude_icase, &exclude);
    if (status == FIM_OK) {
        status =
            fim_exclude_new(args->excludes, args->exclude_count, args->exclude_ignore_case, &extra);
    }
    if (status == FIM_OK) {
        status = fim_compare_new(&compare, &run.comparison);
    }
    int exit_code = FIM_EXIT_OK;
    if (status == FIM_OK) {
        fim_walk_options options = {.open = {.follow_symlinks = baseline->options.follow_symlinks,
                                             .include_offline = baseline->options.include_offline,
                                             .read_owner = true,
                                             .read_xattrs = true},
                                    .cross_mounts = baseline->options.cross_mounts,
                                    .max_depth = baseline->options.max_depth,
                                    .exclude = exclude,
                                    .exclude_files =
                                        (const char *const *)baseline->options.exclude_files,
                                    .exclude_file_count = baseline->options.exclude_file_count,
                                    .extra_exclude = extra,
                                    .report_excluded = true};
        run.options = &options;
        status = compare_tree(args, root, target, &options, &run);
        exit_code = get_exit_code(fim_compare_get_totals(run.comparison));
    }
    if (status != FIM_OK) {
        fim_print_message(status == FIM_ERR_INTERRUPTED ? NULL : run.subject,
                          fim_status_message(status));
        exit_code = fim_status_exit_code(status);
    }
    fim_compare_free(run.comparison);
    fim_exclude_free(extra);
    fim_exclude_free(exclude);
    return exit_code;
}

/* Checks what can only be known once the baseline has been read. Returns NULL if all is well. */
static const char *find_usage_error(const fim_args *args, const fim_baseline *baseline) {
    if (args->algorithm_given && args->algorithm != baseline->algorithm) {
        return "the baseline uses another algorithm";
    }
    if (args->target != NULL) {
        return NULL;
    }
    if (baseline->platform != fim_fs_platform()) {
        return "the baseline was made on another platform (use --target)";
    }
    /* The baseline is untrusted, and connecting to a server can reveal the user's credentials. */
    if (baseline->platform == FIM_PLATFORM_WINDOWS && baseline->root[0] == '\\') {
        return "the recorded root is on a network or a device (use --target)";
    }
    return NULL;
}

static fim_status warn_about_target(const fim_baseline *baseline, const char *target) {
    if (baseline->platform != fim_fs_platform()) {
        fim_print_message(NULL, "warning: the baseline was made on another platform; only fields "
                                "that both have are compared");
    }
    if (strcmp(target, baseline->root) == 0) {
        return FIM_OK;
    }
    char *escaped;
    fim_status status = fim_escape_name(baseline->root, &escaped);
    if (status == FIM_OK) {
        (void)fprintf(stderr, "fim: warning: the baseline was made for another directory: %s\n",
                      escaped);
        free(escaped);
    }
    return status;
}

int fim_run_scan(const fim_args *args) {
    fim_baseline baseline;
    int exit_code = fim_load_baseline(args->baseline, &baseline);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    const char *usage = find_usage_error(args, &baseline);
    if (usage != NULL) {
        fim_print_message(args->baseline, usage);
        fim_baseline_free(&baseline);
        return FIM_EXIT_USAGE;
    }

    const char *target = args->target != NULL ? args->target : baseline.root;
    fim_open_options options = {.follow_symlinks = baseline.options.follow_symlinks};
    fim_node root;
    char *absolute = NULL;
    fim_status status = fim_open_root(target, &options, &root, &absolute);
    if (status != FIM_OK) {
        fim_print_message(target, fim_status_message(status));
        exit_code = fim_status_exit_code(status);
    } else {
        const char *shown = absolute != NULL ? absolute : target;
        status = warn_about_target(&baseline, shown);
        exit_code = status == FIM_OK ? scan_root(args, &baseline, &root, shown)
                                     : fim_status_exit_code(status);
        (void)fim_fs_close(&root); /* only read from, so nothing can be lost */
    }
    free(absolute);
    fim_baseline_free(&baseline);
    return exit_code;
}
