/* SPDX-License-Identifier: Apache-2.0 */
#include "reporting/text.h"

#include <inttypes.h>
#include <string.h>

static const struct {
    const char *label;
    const char *color; /* parameters of the ANSI sequence */
} results[FIM_RESULT_COUNT] = {
    [FIM_RESULT_OK] = {"[OK]", "32"},         [FIM_RESULT_MODIFIED] = {"[MOD]", "31"},
    [FIM_RESULT_METADATA] = {"[META]", "33"}, [FIM_RESULT_RENAMED] = {"[REN?]", "36"},
    [FIM_RESULT_NEW] = {"[NEW]", "32"},       [FIM_RESULT_DELETED] = {"[DEL]", "31"},
    [FIM_RESULT_CHANGING] = {"[CHG]", "35"},  [FIM_RESULT_ERROR] = {"[ERR]", "1;31"},
    [FIM_RESULT_SKIPPED] = {"[SKIP]", "34"},
};

static const char *const reasons[FIM_REASON_COUNT] = {
    [FIM_REASON_EXCLUDED_BY_SCAN] = "excluded by this scan",
    [FIM_REASON_EXCLUDED_BY_BASELINE] = "matches an exclusion of the baseline",
    [FIM_REASON_NOT_CHECKED] = "inside a directory that was not checked",
    [FIM_REASON_NOT_COVERED] = "outside the options of one baseline",
    [FIM_REASON_NO_DIGEST] = "no baseline digest",
    [FIM_REASON_NOT_IN_BASELINE] = "not in the baseline",
};

void fim_text_field(fim_buffer *b, const char *label, const char *text) {
    fim_buffer_format(b, "%-13s", label);
    fim_buffer_add_name(b, text);
    fim_buffer_add(b, "\n");
}

/* Adds names with commas between them, or "none". */
static void add_names(fim_buffer *b, char *const *names, size_t count) {
    for (size_t i = 0; i < count; i++) {
        fim_buffer_add(b, i == 0 ? "" : ", ");
        fim_buffer_add_name(b, names[i]);
    }
    fim_buffer_add(b, count == 0 ? "none" : "");
}

static void add_exclusions(fim_buffer *b, const fim_baseline_options *options) {
    size_t total = options->exclude_count + options->exclude_file_count;
    fim_buffer_format(b, "%-13s", "Exclusions:");
    if (options->exclude_count > 0 || total == 0) {
        add_names(b, options->exclude, options->exclude_count);
    }
    if (options->exclude_count > 0 && options->exclude_icase) {
        fim_buffer_add(b, " (ignoring case)");
    }
    for (size_t i = 0; i < options->exclude_file_count; i++) {
        fim_buffer_add(b, i == 0 && options->exclude_count == 0 ? "" : ", ");
        fim_buffer_add_name(b, options->exclude_files[i]);
        fim_buffer_add(b, " (only as a regular file)");
    }
    fim_buffer_add(b, "\n");
}

void fim_text_options(fim_buffer *b, const fim_baseline_options *options) {
    add_exclusions(b, options);
    const struct {
        bool set;
        const char *name;
    } flags[] = {{options->follow_symlinks, "follow-symlinks"},
                 {options->cross_mounts, "cross-mounts"},
                 {options->include_offline, "include-offline"}};
    const char *separator = "";
    fim_buffer_format(b, "%-13s", "Options:");
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        if (flags[i].set) {
            fim_buffer_format(b, "%s%s", separator, flags[i].name);
            separator = ", ";
        }
    }
    if (options->max_depth != 0) {
        fim_buffer_format(b, "%smax-depth %" PRIu32, separator, options->max_depth);
        separator = ", ";
    }
    fim_buffer_add(b, separator[0] == '\0' ? "none\n" : "\n");
}

void fim_text_no_digest(fim_buffer *b, const fim_baseline_counts *counts) {
    uint64_t placeholder = counts->skipped[FIM_SKIP_PLACEHOLDER];
    uint64_t pseudo = counts->skipped[FIM_SKIP_PSEUDO_FS];
    fim_buffer_format(b,
                      "No baseline digest: %" PRIu64 " (error %" PRIu64 ", placeholder %" PRIu64
                      ", pseudo-filesystem %" PRIu64 ")\n",
                      counts->errors + placeholder + pseudo, counts->errors, placeholder, pseudo);
}

void fim_text_signature(fim_buffer *b, const fim_signature_info *signature) {
    if (signature->state != FIM_SIGNATURE_VALID) {
        fim_text_field(
            b, "Signature:", signature->state == FIM_SIGNATURE_NONE ? "none" : "not checked");
        return;
    }
    /* The whole fingerprint is in JSON and in the output of check-sig. */
    const char *digits = strchr(signature->key_fingerprint, ':');
    fim_buffer_format(b, "%-13svalid (key %.8s)\n", "Signature:", digits == NULL ? "" : digits + 1);
}

void fim_text_complete(fim_buffer *b, const fim_baseline *baseline) {
    fim_text_field(b, "Complete:", baseline->counts.errors == 0 ? "yes" : "no (PARTIAL baseline)");
}

void fim_text_baseline(fim_buffer *b, const char *file, const fim_signature_info *signature,
                       const fim_baseline *baseline) {
    fim_text_field(b, "Baseline:", file);
    fim_text_field(b, "ID:", baseline->id);
    fim_text_field(b, "Created:", baseline->created);
    fim_text_signature(b, signature);
    fim_text_field(b, "FIM version:", baseline->fim_version);
    fim_text_field(b, "Host:", baseline->host);
    fim_text_field(b, "Platform:", fim_platform_name(baseline->platform));
    fim_text_field(b, "Root:", baseline->root);
    fim_text_field(b, "Algorithm:", fim_algorithm_label(baseline->algorithm));
    fim_text_options(b, &baseline->options);
    const fim_baseline_counts *counts = &baseline->counts;
    fim_text_complete(b, baseline);
    fim_buffer_format(b, "%-13s%zu", "Entries:", baseline->entry_count);
    const char *separator = " (";
    for (int i = 0; i < FIM_COUNT_TYPES; i++) {
        if (counts->types[i] > 0) {
            fim_buffer_format(b, "%s%s %" PRIu64, separator, fim_count_type_names[i],
                              counts->types[i]);
            separator = ", ";
        }
    }
    fim_buffer_add(b, separator[0] == ',' ? ")\n" : "\n");
    fim_text_no_digest(b, counts);
}

static void start_part(fim_buffer *b, bool *any) {
    fim_buffer_add(b, *any ? "; " : "");
    *any = true;
}

/* The label comes before the name, so that no name can look like another change. */
static void add_stream_change(fim_buffer *b, const fim_stream_change *change) {
    fim_buffer_format(b, "stream %s: ", fim_stream_change_name(change->kind));
    fim_buffer_add_name(b, change->name);
    if (change->kind == FIM_STREAM_CHANGED) {
        fim_buffer_format(b, ", %" PRIu64 " -> %" PRIu64 " bytes", change->old_size,
                          change->new_size);
    } else {
        fim_buffer_format(b, ", %" PRIu64 " bytes",
                          change->kind == FIM_STREAM_ADDED ? change->new_size : change->old_size);
    }
}

/* Adds the fields, apart from the streams, which have more to say. */
static void add_fields(fim_buffer *b, const fim_finding *finding, bool *any) {
    const fim_text_list *fields = &finding->fields;
    bool first = true;
    for (size_t i = 0; i < fields->count; i++) {
        const char *name = fields->items[i];
        /* If nothing else differs, that the content does is what the label says. */
        bool is_content = finding->result == FIM_RESULT_MODIFIED && strcmp(name, "content") == 0;
        if (strcmp(name, "streams") == 0 || (is_content && finding->streams.count == 0)) {
            continue;
        }
        if (first) {
            start_part(b, any);
            fim_buffer_add(b, finding->reason == FIM_REASON_NO_DIGEST ? "changed: " : "");
        }
        fim_buffer_add(b, first ? "" : ", ");
        fim_buffer_add_name(b, name);
        first = false;
    }
    for (size_t i = 0; i < finding->streams.count; i++) {
        start_part(b, any);
        add_stream_change(b, &finding->streams.items[i]);
    }
}

void fim_text_detail(fim_buffer *b, const fim_finding *finding) {
    bool any = false;
    if (finding->reason == FIM_REASON_PLACEHOLDER || finding->reason == FIM_REASON_PSEUDO_FS) {
        start_part(b, &any);
        fim_buffer_add(b, fim_status_message(finding->reason == FIM_REASON_PLACEHOLDER
                                                 ? FIM_ERR_OFFLINE
                                                 : FIM_ERR_PSEUDO_FS));
    } else if (finding->reason != FIM_REASON_NONE) {
        start_part(b, &any);
        fim_buffer_add(b, reasons[finding->reason]);
    }
    if (finding->type_differs) {
        start_part(b, &any);
        fim_buffer_format(b, "type: %s -> %s", fim_type_name(finding->old_type),
                          fim_type_name(finding->new_type));
    }
    add_fields(b, finding, &any);
    if (finding->error != FIM_OK) {
        start_part(b, &any);
        fim_buffer_add(b, fim_status_message(finding->error));
    }
    if (finding->baseline_error != FIM_OK && finding->reason != FIM_REASON_NO_DIGEST) {
        start_part(b, &any);
        fim_buffer_format(b, "error in the baseline: %s",
                          fim_status_message(finding->baseline_error));
    }
}

void fim_text_color(fim_buffer *b, fim_result result, bool color) {
    if (color) {
        fim_buffer_format(b, "\x1B[%sm", results[result].color);
    }
}

void fim_text_color_end(fim_buffer *b, bool color) {
    fim_buffer_add(b, color ? "\x1B[0m" : "");
}

void fim_text_findings(fim_buffer *b, const fim_findings *findings, bool color) {
    fim_buffer detail = {0};
    for (size_t i = 0; i < findings->count; i++) {
        const fim_finding *finding = &findings->items[i];
        fim_text_color(b, finding->result, color);
        fim_buffer_add(b, results[finding->result].label);
        fim_text_color_end(b, color);
        /* Names start in the same column. */
        fim_buffer_format(b, "%*s", (int)(7 - strlen(results[finding->result].label)), "");
        if (finding->old_path != NULL) {
            fim_buffer_add_name(b, finding->old_path);
            fim_buffer_add(b, " -> ");
        }
        fim_buffer_add_name(b, finding->path);
        detail.size = 0;
        fim_text_detail(&detail, finding);
        if (detail.size > 0) {
            fim_buffer_format(b, " (%s)", detail.data);
        }
        fim_buffer_add(b, "\n");
    }
    if (detail.status != FIM_OK && b->status == FIM_OK) {
        b->status = detail.status;
    }
    fim_buffer_free(&detail);
}

static void add_source(fim_buffer *b, const char *label, const fim_report_source *source) {
    fim_text_field(b, label, source->file);
    fim_text_field(b, "ID:", source->baseline->id);
    fim_text_field(b, "Created:", source->baseline->created);
    fim_text_signature(b, &source->signature);
}

void fim_text_header(fim_buffer *b, const fim_report *report) {
    if (!report->is_diff) {
        add_source(b, "Baseline:", &report->old);
        fim_text_field(b, "Target:", report->target);
        fim_text_options(b, &report->old.baseline->options);
        fim_buffer_add(b, "\n");
        return;
    }
    const struct {
        const char *label;
        const fim_report_source *source;
    } sides[] = {{"Old:", &report->old}, {"New:", &report->new}};
    for (size_t i = 0; i < sizeof sides / sizeof sides[0]; i++) {
        const fim_baseline *baseline = sides[i].source->baseline;
        add_source(b, sides[i].label, sides[i].source);
        fim_text_field(b, "Root:", baseline->root);
        fim_text_field(b, "Algorithm:", fim_algorithm_label(baseline->algorithm));
        fim_text_options(b, &baseline->options);
        fim_buffer_add(b, "\n");
    }
}

/* The value of the option, or of the algorithm, that has this name in the format. */
static void add_option_value(fim_buffer *b, const fim_baseline *baseline, const char *name) {
    const fim_baseline_options *options = &baseline->options;
    const struct {
        const char *name;
        bool value;
    } flags[] = {{"exclude_icase", options->exclude_icase},
                 {"follow_symlinks", options->follow_symlinks},
                 {"cross_mounts", options->cross_mounts},
                 {"include_offline", options->include_offline}};
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        if (strcmp(name, flags[i].name) == 0) {
            fim_buffer_add(b, flags[i].value ? "yes" : "no");
            return;
        }
    }
    if (strcmp(name, "algorithm") == 0) {
        fim_buffer_add(b, fim_algorithm_label(baseline->algorithm));
    } else if (strcmp(name, "exclude") == 0) {
        add_names(b, options->exclude, options->exclude_count);
    } else if (strcmp(name, "exclude_files") == 0) {
        add_names(b, options->exclude_files, options->exclude_file_count);
    } else if (strcmp(name, "xattr_names") == 0) {
        add_names(b, options->xattr_names, options->xattr_name_count);
    } else if (options->max_depth == 0) {
        fim_buffer_add(b, "none");
    } else {
        fim_buffer_format(b, "%" PRIu32, options->max_depth);
    }
}

/* Says why some things could not be compared, or not with certainty. */
static void add_differing_options(fim_buffer *b, const fim_report *report) {
    if (!report->is_diff) {
        if (report->options_differ.count > 0) { /* only the attributes can differ in a scan */
            const fim_baseline_options *options = &report->old.baseline->options;
            fim_buffer_add(b, "Extended attributes differ: baseline ");
            add_names(b, options->xattr_names, options->xattr_name_count);
            fim_buffer_add(b, "; this scan ");
            add_names(b, report->scan_xattr_names.items, report->scan_xattr_names.count);
            fim_buffer_add(b, ". Only names in both were compared.\n");
        }
        return;
    }
    for (size_t i = 0; i < report->options_differ.count; i++) {
        const char *name = report->options_differ.items[i];
        fim_buffer_format(b, "Option differs: %s: ", name);
        add_option_value(b, report->old.baseline, name);
        fim_buffer_add(b, " -> ");
        add_option_value(b, report->new.baseline, name);
        fim_buffer_add(b, "\n");
    }
}

static void add_counts(fim_buffer *b, const fim_report *report) {
    static const struct {
        const char *name;
        fim_result result;
    } columns[] = {{"Unchanged", FIM_RESULT_OK},      {"Modified", FIM_RESULT_MODIFIED},
                   {"Metadata", FIM_RESULT_METADATA}, {"Renamed", FIM_RESULT_RENAMED},
                   {"Created", FIM_RESULT_NEW},       {"Deleted", FIM_RESULT_DELETED},
                   {"Errors", FIM_RESULT_ERROR},      {"Changing", FIM_RESULT_CHANGING},
                   {"Skipped", FIM_RESULT_SKIPPED}};
    for (size_t i = 0; i < sizeof columns / sizeof columns[0]; i++) {
        fim_buffer_format(b, "%s%s %" PRIu64, i == 0 ? "" : " \xC2\xB7 ", columns[i].name,
                          report->results[columns[i].result]);
    }
    fim_buffer_add(b, "\n");
}

static void add_scan_exclusions(fim_buffer *b, const fim_report *report) {
    bool hidden = false;
    for (size_t i = 0; i < report->scan_exclude.count; i++) {
        fim_buffer_format(b, "Excluded by this scan: %" PRIu64 " by ",
                          report->scan_exclude_hits[i]);
        fim_buffer_add_name(b, report->scan_exclude.items[i]);
        fim_buffer_add(b, "\n");
        hidden = hidden || report->scan_exclude_hits[i] > 0;
    }
    if (hidden) {
        fim_buffer_add(b, "(New files inside excluded directories are not counted.)\n");
    }
}

void fim_text_active_exclusions(fim_buffer *b, const fim_baseline_options *options) {
    if (options->exclude_count + options->exclude_file_count > 0) {
        add_exclusions(b, options);
    }
}

void fim_text_summary(fim_buffer *b, const fim_report *report, bool quiet) {
    if (report->findings.count > 0) {
        fim_buffer_add(b, "\n"); /* between the list and the summary */
    }
    if (quiet) { /* the header, which is missing, has them otherwise */
        fim_text_active_exclusions(b, &report->old.baseline->options);
        if (report->is_diff) {
            fim_text_active_exclusions(b, &report->new.baseline->options);
        }
    } else {
        add_counts(b, report);
    }
    if (!report->is_diff && (!quiet || report->excluded > 0)) {
        fim_buffer_format(b, "Excluded by the baseline: %" PRIu64 "\n", report->excluded);
    }
    add_scan_exclusions(b, report);
    fim_text_no_digest(b, &report->old.baseline->counts);
    if (report->is_diff) {
        fim_buffer_add(b, "In the new baseline: ");
        fim_text_no_digest(b, &report->new.baseline->counts);
    }
    add_differing_options(b, report);
    if (report->entries_with_streams > 0) {
        fim_buffer_format(
            b, "Streams not compared: %" PRIu64 " entries (only one side has recorded them)\n",
            report->entries_with_streams);
    }
    fim_buffer_format(b, "Result: %s%s (exit %d)\n", report->incomplete ? "INCOMPLETE, " : "",
                      report->differences ? "DIFFERENCES FOUND" : "NO DIFFERENCES",
                      report->exit_code);
}

void fim_text_warnings(fim_buffer *b, const fim_report *report, const char *prefix) {
    if (report->other_platform) {
        fim_buffer_format(b, "%swarning: %s; only fields that both have are compared\n", prefix,
                          report->is_diff ? "the baselines were made on different platforms"
                                          : "the baseline was made on another platform");
    }
    if (report->other_target) {
        fim_buffer_format(b, "%swarning: the baseline was made for another directory: ", prefix);
        fim_buffer_add_name(b, report->old.baseline->root);
        fim_buffer_add(b, "\n");
    }
    if (report->different_algorithms) {
        fim_buffer_format(b,
                          "%swarning: the baselines use different algorithms; only metadata and "
                          "presence are compared\n",
                          prefix);
    }
}

void fim_text_similar_names(fim_buffer *b, const fim_report *report, const char *prefix) {
    static const char *const differences[] = {
        [FIM_SIMILAR_NO] = "",
        [FIM_SIMILAR_CASE] = "letter case",
        [FIM_SIMILAR_NORMALIZATION] = "Unicode normalisation",
        [FIM_SIMILAR_BOTH] = "letter case and Unicode normalisation",
    };
    for (size_t i = 0; i < report->similar_count; i++) {
        const fim_similar_pair *pair = &report->similar[i];
        fim_buffer_format(b, "%swarning: deleted ", prefix);
        fim_buffer_add_name(b, pair->old_path);
        fim_buffer_add(b, " and new ");
        fim_buffer_add_name(b, pair->new_path);
        fim_buffer_format(b, " differ only in %s\n", differences[pair->similarity]);
    }
}
