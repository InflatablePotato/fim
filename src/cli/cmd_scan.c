/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/compare.h"
#include "baseline/record.h"
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "cli/report_file.h"
#include "cli/terminal.h"
#include "core/exclude.h"
#include "core/walk.h"
#include "reporting/report.h"
#include "reporting/text.h"

typedef struct {
    const fim_baseline *baseline;
    const fim_walk_options *options;
    fim_hasher *hasher;
    fim_comparison *comparison;
} scan_run;

typedef struct {
    const scan_run *run;
    const fim_walk_entry *object;
} record_request;

static fim_status record(void *context, bool read_content, fim_entry *entry) {
    const record_request *request = context;
    return fim_record_object(request->run->hasher, request->object, &request->run->options->open,
                             request->run->baseline->algorithm, read_content, entry);
}

static fim_status compare_object(void *context, const fim_walk_entry *object) {
    scan_run *run = context;
    if (object->path[0] == '\0') { /* the root itself cannot be listed */
        return object->status;
    }
    record_request request = {.run = run, .object = object};
    const fim_metadata *metadata = object->metadata;
    return fim_compare_next(run->comparison,
                            &(fim_compare_object){.path = object->path,
                                                  .type = object->type,
                                                  .excluded = object->excluded,
                                                  .limit = object->limit,
                                                  .has_size = metadata != NULL,
                                                  .size = metadata != NULL ? metadata->size : 0,
                                                  .record = record,
                                                  .context = &request});
}

/* What was found before an interruption is true, only not complete. */
static void print_partial_results(const fim_args *args, fim_comparison *comparison) {
    if (args->format == FIM_FORMAT_TEXT) {
        fim_buffer text = {0};
        fim_text_findings(&text, fim_compare_findings(comparison), fim_use_color(args));
        (void)fim_buffer_print(&text); /* the scan has failed already */
    }
}

/* Fills in what is known before the scan. */
static fim_status describe_scan(const fim_args *args, const fim_signature_info *signature,
                                const fim_baseline *baseline, const char *target,
                                fim_report *report) {
    fim_status status = fim_report_start(report, args->baseline, signature, baseline);
    if (status == FIM_OK) {
        status = fim_copy_text(target, &report->target);
    }
    for (size_t i = 0; status == FIM_OK && i < args->exclude_count; i++) {
        status = fim_text_list_add(&report->scan_exclude, args->excludes[i]);
    }
    if (status == FIM_OK && args->exclude_count > 0) {
        report->scan_exclude_hits = calloc(args->exclude_count, sizeof *report->scan_exclude_hits);
        status = report->scan_exclude_hits == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    }
    size_t count;
    const char *const *names = fim_fs_xattr_names(&count);
    for (size_t i = 0; status == FIM_OK && i < count; i++) {
        status = fim_text_list_add(&report->scan_xattr_names, names[i]);
    }
    report->scan_exclude_icase = args->exclude_ignore_case;
    report->platform = fim_fs_platform();
    report->includes_unchanged = args->format == FIM_FORMAT_JSON || args->verbose;
    report->other_platform = baseline->platform != report->platform;
    report->other_target = strcmp(target, baseline->root) != 0;
    return status;
}

/* Compares everything and completes the report. Sets *subject to what an error is about. */
static fim_status compare_tree(const fim_args *args, const fim_node *root, scan_run *run,
                               fim_report *report, const char **subject) {
    *subject = "standard output";
    fim_status status = fim_print_report_start(args, report);
    if (status != FIM_OK) {
        return status;
    }
    *subject = report->target;
    fim_progress_start(args);
    status = fim_walk(root, run->options, compare_object, run);
    fim_progress_stop();
    if (status == FIM_OK) {
        status = fim_compare_finish(run->comparison);
    } else {
        print_partial_results(args, run->comparison);
    }
    for (size_t i = 0; status == FIM_OK && i < args->exclude_count; i++) {
        report->scan_exclude_hits[i] = fim_compare_pattern_hits(run->comparison, i);
    }
    if (status == FIM_OK && fim_compare_get_totals(run->comparison)->xattr_names_differ) {
        status = fim_text_list_add(&report->options_differ, "xattr_names");
    }
    return status == FIM_OK ? fim_report_finish(report, run->comparison) : status;
}

static int scan_root(const fim_args *args, const fim_signature_info *signature,
                     const fim_baseline *baseline, const fim_node *root, const char *target,
                     fim_output *report_file) {
    fim_exclude *exclude = NULL;
    fim_exclude *extra = NULL;
    scan_run run = {.baseline = baseline};
    fim_report report;
    const char *subject = target;
    fim_status status = describe_scan(args, signature, baseline, target, &report);
    if (status == FIM_OK) {
        status = fim_exclude_new((const char *const *)baseline->options.exclude,
                                 baseline->options.exclude_count, baseline->options.exclude_icase,
                                 &exclude);
    }
    if (status == FIM_OK) {
        status =
            fim_exclude_new(args->excludes, args->exclude_count, args->exclude_ignore_case, &extra);
    }
    if (status == FIM_OK) {
        status = fim_hasher_new(&run.hasher);
    }
    if (status == FIM_OK) {
        fim_compare_options compare = {.baseline = baseline,
                                       .platform = report.platform,
                                       .patterns = args->excludes,
                                       .pattern_count = args->exclude_count,
                                       .patterns_ignore_case = args->exclude_ignore_case,
                                       .keep_unchanged = report.includes_unchanged};
        compare.xattr_names = fim_fs_xattr_names(&compare.xattr_name_count);
        status = fim_compare_new(&compare, &run.comparison);
    }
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
        status = compare_tree(args, root, &run, &report, &subject);
    }
    int exit_code;
    if (status == FIM_OK) {
        exit_code = fim_complete_report(args, &report, report_file);
    } else {
        fim_print_message(status == FIM_ERR_INTERRUPTED ? NULL : subject,
                          fim_status_message(status));
        exit_code = fim_status_exit_code(status);
    }
    fim_compare_free(run.comparison);
    fim_hasher_free(run.hasher);
    fim_exclude_free(extra);
    fim_exclude_free(exclude);
    fim_report_free(&report);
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

static int scan_target(const fim_args *args, const fim_signature_info *signature,
                       const fim_baseline *baseline, fim_output *report_file) {
    const char *target = args->target != NULL ? args->target : baseline->root;
    fim_open_options options = {.follow_symlinks = baseline->options.follow_symlinks};
    fim_node root;
    char *absolute = NULL;
    fim_status status = fim_open_root(target, &options, &root, &absolute);
    if (status != FIM_OK) {
        fim_print_message(target, fim_status_message(status));
        return fim_status_exit_code(status);
    }
    int exit_code = scan_root(args, signature, baseline, &root,
                              absolute != NULL ? absolute : target, report_file);
    (void)fim_fs_close(&root); /* only read from, so nothing can be lost */
    free(absolute);
    return exit_code;
}

int fim_run_scan(const fim_args *args) {
    fim_signature_info signature;
    fim_baseline baseline;
    int exit_code = fim_load_baseline(args, &signature, &baseline);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    const char *usage = find_usage_error(args, &baseline);
    if (usage != NULL) {
        fim_print_message(args->baseline, usage);
        fim_baseline_free(&baseline);
        return FIM_EXIT_USAGE;
    }
    fim_output *report_file;
    exit_code = fim_open_report_file(args, &args->baseline, 1, &report_file);
    if (exit_code == FIM_EXIT_OK) {
        exit_code = scan_target(args, &signature, &baseline, report_file);
    }
    fim_output_close(report_file);
    fim_baseline_free(&baseline);
    return exit_code;
}
