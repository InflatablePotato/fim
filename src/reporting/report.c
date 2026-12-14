/* SPDX-License-Identifier: Apache-2.0 */
#include "reporting/report.h"

#include <stdlib.h>
#include <string.h>

#include "baseline/json.h"
#include "baseline/record.h"
#include "core/path.h"
#include "reporting/report_json.h"
#include "version.h"

const char *const fim_report_count_names[FIM_RESULT_COUNT] = {
    [FIM_RESULT_OK] = "unchanged",      [FIM_RESULT_MODIFIED] = "modified",
    [FIM_RESULT_METADATA] = "metadata", [FIM_RESULT_RENAMED] = "renamed",
    [FIM_RESULT_NEW] = "created",       [FIM_RESULT_DELETED] = "deleted",
    [FIM_RESULT_CHANGING] = "changing", [FIM_RESULT_ERROR] = "errors",
    [FIM_RESULT_SKIPPED] = "skipped",
};

const char *const fim_signature_names[3] = {
    [FIM_SIGNATURE_NOT_CHECKED] = "not_checked",
    [FIM_SIGNATURE_NONE] = "none",
    [FIM_SIGNATURE_VALID] = "valid",
};

const char *const fim_similarity_names[] = {
    [FIM_SIMILAR_NO] = "",
    [FIM_SIMILAR_CASE] = "case",
    [FIM_SIMILAR_NORMALIZATION] = "normalization",
    [FIM_SIMILAR_BOTH] = "both",
};

static fim_status set_now(char text[FIM_TIME_TEXT_SIZE]) {
    return fim_time_format(fim_clock_now(), text) ? FIM_OK : FIM_ERR_IO;
}

fim_status fim_report_start(fim_report *report, const char *file,
                            const fim_signature_info *signature, const fim_baseline *baseline) {
    *report = (fim_report){.old = {.baseline = baseline, .signature = *signature}};
    fim_status status = set_now(report->started);
    if (status == FIM_OK) {
        status = fim_copy_text(FIM_VERSION, &report->fim_version);
    }
    if (status == FIM_OK) {
        status = fim_copy_text(file, &report->old.file);
    }
    return status == FIM_OK ? fim_copy_host_name(&report->host) : status;
}

int fim_report_exit_code(bool differences, bool incomplete) {
    return fim_exit_code_worst(differences ? FIM_EXIT_DIFFERENCES : FIM_EXIT_OK,
                               incomplete ? FIM_EXIT_IO : FIM_EXIT_OK);
}

static fim_status copy_similar(fim_report *report, const fim_comparison *comparison) {
    size_t count;
    const fim_similar_pair *pairs = fim_compare_similar(comparison, &count);
    if (count == 0) {
        return FIM_OK;
    }
    report->similar = calloc(count, sizeof *report->similar);
    if (report->similar == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < count; i++) {
        fim_similar_pair *pair = &report->similar[report->similar_count++];
        pair->similarity = pairs[i].similarity;
        status = fim_copy_text(pairs[i].old_path, &pair->old_path);
        if (status == FIM_OK) {
            status = fim_copy_text(pairs[i].new_path, &pair->new_path);
        }
    }
    return status;
}

fim_status fim_report_finish(fim_report *report, fim_comparison *comparison) {
    const fim_compare_totals *totals = fim_compare_get_totals(comparison);
    memcpy(report->results, totals->results, sizeof report->results);
    report->excluded = totals->excluded;
    report->entries_with_streams = totals->streams_not_compared;
    report->differences = totals->differences;
    report->incomplete = totals->incomplete;
    report->exit_code = fim_report_exit_code(totals->differences, totals->incomplete);
    fim_findings *findings = fim_compare_findings(comparison);
    report->findings = *findings;
    *findings = (fim_findings){0};
    fim_status status = set_now(report->finished);
    return status == FIM_OK ? copy_similar(report, comparison) : status;
}

static void free_source(fim_report_source *source) {
    free(source->file);
    if (source->owned != NULL) {
        fim_baseline_free(source->owned);
        free(source->owned);
    }
}

void fim_report_free(fim_report *report) {
    free(report->fim_version);
    free(report->host);
    free(report->target);
    free_source(&report->old);
    free_source(&report->new);
    fim_text_list_free(&report->scan_exclude);
    free(report->scan_exclude_hits);
    fim_text_list_free(&report->scan_xattr_names);
    fim_text_list_free(&report->options_differ);
    for (size_t i = 0; i < report->similar_count; i++) {
        free(report->similar[i].old_path);
        free(report->similar[i].new_path);
    }
    free(report->similar);
    fim_findings_free(&report->findings);
    *report = (fim_report){0};
}

/*
 * A report can mix paths from two platforms, so names that are not Unicode are always written as
 * the bytes that FIM uses internally, and not as UTF-16 like in a baseline from Windows.
 */
#define ADD_PATH(w, object, path, key)                                                             \
    fim_json_add_path((w), (object), (path), false, key, key "_b64", key "_display")

fim_status fim_report_add_source(fim_json_writer *w, yyjson_mut_val *root, const char *key,
                                 const fim_report_source *source, yyjson_mut_val **added) {
    yyjson_mut_doc *doc = w->doc;
    const fim_baseline *baseline = source->baseline;
    yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, key);
    *added = object;
    fim_status status = ADD_PATH(w, object, source->file, "file");
    fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "id", baseline->id));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "created", baseline->created));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "signature",
                                             fim_signature_names[source->signature.state]));
    if (source->signature.state == FIM_SIGNATURE_VALID) {
        fim_json_add_copy(w, object, "key_fingerprint", source->signature.key_fingerprint);
    }
    fim_json_check(
        w, yyjson_mut_obj_add_str(doc, object, "platform", fim_platform_name(baseline->platform)));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "root", baseline->root));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "algorithm",
                                             fim_algorithm_name(baseline->algorithm)));
    fim_json_add_options(w, object, &baseline->options);
    yyjson_mut_val *numbers = yyjson_mut_obj_add_obj(doc, object, "no_digest");
    fim_json_check(w, yyjson_mut_obj_add_uint(doc, numbers, "error", baseline->counts.errors));
    for (int i = 0; i < FIM_SKIP_COUNT; i++) {
        fim_json_check(w, yyjson_mut_obj_add_uint(doc, numbers,
                                                  fim_skip_reason_name((fim_skip_reason)i),
                                                  baseline->counts.skipped[i]));
    }
    return status;
}

static void add_scan_options(fim_json_writer *w, yyjson_mut_val *root, const fim_report *report) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *list = yyjson_mut_obj_add_arr(doc, root, "scan_exclude");
    fim_json_check(w, list != NULL);
    for (size_t i = 0; i < report->scan_exclude.count; i++) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        fim_json_check(
            w, yyjson_mut_obj_add_str(doc, object, "pattern", report->scan_exclude.items[i]));
        fim_json_check(w,
                       yyjson_mut_obj_add_uint(doc, object, "hits", report->scan_exclude_hits[i]));
    }
    fim_json_check(
        w, yyjson_mut_obj_add_bool(doc, root, "scan_exclude_icase", report->scan_exclude_icase));
    fim_json_add_texts(w, root, "scan_xattr_names", report->scan_xattr_names.items,
                       report->scan_xattr_names.count);
}

static void add_conditions(fim_json_writer *w, yyjson_mut_val *root, const fim_report *report) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *counts = yyjson_mut_obj_add_obj(doc, root, "counts");
    for (int i = 0; i < FIM_RESULT_COUNT; i++) {
        fim_json_check(
            w, yyjson_mut_obj_add_uint(doc, counts, fim_report_count_names[i], report->results[i]));
    }
    fim_json_check(w, yyjson_mut_obj_add_uint(doc, counts, "excluded", report->excluded));

    yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, "conditions");
    fim_json_check(w, yyjson_mut_obj_add_bool(doc, object, "differences", report->differences));
    fim_json_check(w, yyjson_mut_obj_add_bool(doc, object, "incomplete", report->incomplete));
    fim_json_add_texts(w, object, "options_differ", report->options_differ.items,
                       report->options_differ.count);
    fim_json_check(w, yyjson_mut_obj_add_uint(doc, object, "entries_with_streams",
                                              report->entries_with_streams));
}

static fim_status add_warnings(fim_json_writer *w, yyjson_mut_val *root, const fim_report *report) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *list = yyjson_mut_obj_add_arr(doc, root, "warnings");
    fim_json_check(w, list != NULL);
    const struct {
        bool set;
        const char *kind;
    } simple[] = {{report->other_platform, "other_platform"},
                  {report->other_target, "other_target"},
                  {report->different_algorithms, "different_algorithms"}};
    for (size_t i = 0; i < sizeof simple / sizeof simple[0]; i++) {
        if (simple[i].set) {
            yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
            fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "kind", simple[i].kind));
        }
    }
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < report->similar_count; i++) {
        const fim_similar_pair *pair = &report->similar[i];
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "kind", "similar_names"));
        status = ADD_PATH(w, object, pair->old_path, "old_path");
        if (status == FIM_OK) {
            status = ADD_PATH(w, object, pair->new_path, "new_path");
        }
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "difference",
                                                 fim_similarity_names[pair->similarity]));
    }
    return status;
}

static fim_status add_stream_changes(fim_json_writer *w, yyjson_mut_val *object,
                                     const fim_stream_changes *changes) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *list = yyjson_mut_obj_add_arr(doc, object, "streams");
    fim_json_check(w, list != NULL);
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < changes->count; i++) {
        const fim_stream_change *change = &changes->items[i];
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, list);
        status = ADD_PATH(w, item, change->name, "name");
        fim_json_check(
            w, yyjson_mut_obj_add_str(doc, item, "change", fim_stream_change_name(change->kind)));
        if (change->kind != FIM_STREAM_ADDED) {
            fim_json_check(w, yyjson_mut_obj_add_uint(doc, item, "old_size", change->old_size));
        }
        if (change->kind != FIM_STREAM_REMOVED) {
            fim_json_check(w, yyjson_mut_obj_add_uint(doc, item, "new_size", change->new_size));
        }
    }
    return status;
}

static fim_status add_finding(fim_json_writer *w, yyjson_mut_val *list,
                              const fim_finding *finding) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
    fim_json_check(w,
                   yyjson_mut_obj_add_str(doc, object, "result", fim_result_name(finding->result)));
    fim_status status;
    if (finding->old_path != NULL) {
        status = ADD_PATH(w, object, finding->old_path, "old_path");
        if (status == FIM_OK) {
            status = ADD_PATH(w, object, finding->path, "new_path");
        }
        fim_json_check(w, yyjson_mut_obj_add_bool(doc, object, "inferred", true));
    } else {
        status = ADD_PATH(w, object, finding->path, "path");
    }
    if (finding->reason != FIM_REASON_NONE) {
        fim_json_check(
            w, yyjson_mut_obj_add_str(doc, object, "reason", fim_reason_name(finding->reason)));
    }
    if (finding->type_differs) {
        fim_json_check(
            w, yyjson_mut_obj_add_str(doc, object, "old_type", fim_type_name(finding->old_type)));
        fim_json_check(
            w, yyjson_mut_obj_add_str(doc, object, "new_type", fim_type_name(finding->new_type)));
    }
    if (finding->fields.count > 0) {
        fim_json_add_texts(w, object, "fields", finding->fields.items, finding->fields.count);
    }
    if (status == FIM_OK && finding->streams.count > 0) {
        status = add_stream_changes(w, object, &finding->streams);
    }
    if (finding->error != FIM_OK) {
        fim_json_check(
            w, yyjson_mut_obj_add_str(doc, object, "error", fim_error_name(finding->error)));
    }
    if (finding->baseline_error != FIM_OK) {
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "baseline_error",
                                                 fim_error_name(finding->baseline_error)));
    }
    return status;
}

static fim_status build(fim_json_writer *w, const fim_report *report, bool with_unchanged) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "format", FIM_REPORT_FORMAT));
    fim_json_check(w, yyjson_mut_obj_add_uint(doc, root, "version", 1));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "fim_version", report->fim_version));
    fim_json_check(w,
                   yyjson_mut_obj_add_str(doc, root, "command", report->is_diff ? "diff" : "scan"));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "started", report->started));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "finished", report->finished));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "host", report->host));
    fim_json_check(
        w, yyjson_mut_obj_add_str(doc, root, "platform", fim_platform_name(report->platform)));
    fim_status status = report->is_diff ? FIM_OK : ADD_PATH(w, root, report->target, "target");
    yyjson_mut_val *source;
    if (status == FIM_OK) {
        status = fim_report_add_source(w, root, "baseline", &report->old, &source);
    }
    if (status == FIM_OK && report->is_diff) {
        status = fim_report_add_source(w, root, "new_baseline", &report->new, &source);
    }
    if (!report->is_diff) {
        add_scan_options(w, root, report);
    }
    with_unchanged = with_unchanged && report->includes_unchanged;
    fim_json_check(w, yyjson_mut_obj_add_bool(doc, root, "includes_unchanged", with_unchanged));
    add_conditions(w, root, report);
    if (status == FIM_OK) {
        status = add_warnings(w, root, report);
    }
    fim_json_check(w, yyjson_mut_obj_add_int(doc, root, "exit_code", report->exit_code));
    yyjson_mut_val *entries = yyjson_mut_obj_add_arr(doc, root, "entries");
    fim_json_check(w, entries != NULL);
    for (size_t i = 0; status == FIM_OK && !w->failed && i < report->findings.count; i++) {
        const fim_finding *finding = &report->findings.items[i];
        if (finding->result != FIM_RESULT_OK || with_unchanged) {
            status = add_finding(w, entries, finding);
        }
    }
    return status;
}

fim_status fim_report_write(const fim_report *report, bool with_unchanged, char **text,
                            size_t *size) {
    fim_json_writer w = {.doc = yyjson_mut_doc_new(NULL)};
    fim_status status = w.doc == NULL ? FIM_ERR_NO_MEMORY : build(&w, report, with_unchanged);
    return fim_json_finish(&w, status, text, size);
}
