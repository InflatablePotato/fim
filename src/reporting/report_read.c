/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "baseline/json.h"
#include "core/exclude.h"
#include "core/path.h"
#include "reporting/report.h"

/*
 * Everything here works on untrusted input, with the rules of the baseline parser. In addition,
 * what a report says about itself must agree with its entries, so that an edited report cannot say
 * that all is well above a list of differences.
 */

/* "xattr_names" is the only one that can differ in a scan. */
static const char *const option_names[] = {"algorithm",       "exclude",         "exclude_files",
                                           "exclude_icase",   "follow_symlinks", "cross_mounts",
                                           "include_offline", "max_depth",       "xattr_names"};

static const char *const field_names[] = {"content", "streams",   "link_target", "size",
                                          "mtime",   "nlink",     "mode",        "uid",
                                          "gid",     "owner_sid", "win_attrs"};

/* Returns the position of text, or count. */
static size_t find_text(const char *const *texts, size_t count, const char *text) {
    size_t i = 0;
    while (i < count && strcmp(texts[i], text) != 0) {
        i++;
    }
    return i;
}

static fim_status copy_member(yyjson_val *value, char **copy, fim_baseline_error *error,
                              const char *message) {
    const char *text = fim_json_text(value);
    return text == NULL ? fim_json_invalid(error, message) : fim_copy_text(text, copy);
}

/* A path of the user's choice. It is only shown. */
static fim_status copy_shown_path(yyjson_val *const *values, char **path, fim_baseline_error *error,
                                  const char *message) {
    fim_status status = fim_json_shown_path(values[0], values[1], values[2], false, path);
    return status == FIM_ERR_INVALID_PATH ? fim_json_invalid(error, message) : status;
}

/* A path inside the root. windows is set if every platform in the report is Windows. */
static fim_status copy_relative_path(yyjson_val *const *values, bool windows, char **path,
                                     fim_baseline_error *error) {
    fim_status status = copy_shown_path(values, path, error, "invalid or missing path");
    if (status == FIM_OK && fim_path_validate(*path, strlen(*path), windows) != FIM_OK) {
        status = fim_json_invalid(error, "invalid path");
    }
    return status;
}

static fim_status parse_time(yyjson_val *value, char text[FIM_TIME_TEXT_SIZE],
                             fim_baseline_error *error) {
    const char *time = fim_json_text(value);
    if (time == NULL || strlen(time) >= FIM_TIME_TEXT_SIZE || !fim_time_text_is_valid(time)) {
        return fim_json_invalid(error, "invalid or missing \"started\" or \"finished\"");
    }
    memcpy(text, time, strlen(time) + 1);
    return FIM_OK;
}

/* Reports of versions before 0.5 have only "not_checked". */
static fim_status parse_signature(yyjson_val *state, yyjson_val *fingerprint,
                                  fim_signature_info *signature, fim_baseline_error *error) {
    enum { COUNT = sizeof fim_signature_names / sizeof fim_signature_names[0] };
    const char *name = fim_json_text(state);
    size_t found = name == NULL ? COUNT : find_text(fim_signature_names, COUNT, name);
    if (found == COUNT) {
        return fim_json_invalid(error, "unknown or missing \"signature\"");
    }
    signature->state = (fim_signature_state)found;
    if (signature->state != FIM_SIGNATURE_VALID && fingerprint == NULL) {
        return FIM_OK;
    }
    const char *text = fim_json_text(fingerprint);
    if (signature->state != FIM_SIGNATURE_VALID || text == NULL ||
        !fim_digest_text_is_valid(FIM_ALG_SHA256, text)) {
        return fim_json_invalid(error, "\"key_fingerprint\" does not match \"signature\"");
    }
    memcpy(signature->key_fingerprint, text, strlen(text) + 1);
    return FIM_OK;
}

static fim_status parse_source(yyjson_val *object, fim_report_source *source,
                               fim_baseline_error *error) {
    enum {
        FILE_PATH,
        FILE_B64,
        FILE_DISPLAY,
        ID,
        CREATED,
        SIGNATURE,
        FINGERPRINT,
        PLATFORM,
        ROOT,
        ALGORITHM,
        OPTIONS,
        NO_DIGEST,
        N
    };
    static const char *const names[N] = {"file",    "file_b64",  "file_display",    "id",
                                         "created", "signature", "key_fingerprint", "platform",
                                         "root",    "algorithm", "options",         "no_digest"};
    yyjson_val *values[N];
    fim_status status = fim_json_members(object, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    source->owned = calloc(1, sizeof *source->owned);
    if (source->owned == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    source->baseline = source->owned;
    status = copy_shown_path(&values[FILE_PATH], &source->file, error, "invalid \"file\"");
    if (status == FIM_OK) {
        status = fim_json_identity(&(fim_json_identity_values){.id = values[ID],
                                                               .created = values[CREATED],
                                                               .platform = values[PLATFORM],
                                                               .root = values[ROOT],
                                                               .algorithm = values[ALGORITHM],
                                                               .options = values[OPTIONS]},
                                   source->owned, error);
    }
    if (status == FIM_OK) {
        status = parse_signature(values[SIGNATURE], values[FINGERPRINT], &source->signature, error);
    }
    if (status != FIM_OK) {
        return status;
    }
    const char *reasons[1 + FIM_SKIP_COUNT] = {"error"};
    uint64_t numbers[1 + FIM_SKIP_COUNT];
    for (int i = 0; i < FIM_SKIP_COUNT; i++) {
        reasons[i + 1] = fim_skip_reason_name((fim_skip_reason)i);
    }
    status = fim_json_numbers(values[NO_DIGEST], reasons, 1 + FIM_SKIP_COUNT, numbers, error);
    if (status == FIM_OK) {
        source->owned->counts.errors = numbers[0];
        memcpy(source->owned->counts.skipped, numbers + 1, sizeof source->owned->counts.skipped);
    }
    return status;
}

static fim_status parse_scan_exclude(yyjson_val *list, fim_report *report,
                                     fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return fim_json_invalid(error, "\"scan_exclude\" must be a list");
    }
    size_t count = yyjson_arr_size(list);
    if (count == 0) {
        return FIM_OK;
    }
    report->scan_exclude_hits = calloc(count, sizeof *report->scan_exclude_hits);
    if (report->scan_exclude_hits == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        static const char *const names[] = {"pattern", "hits"};
        yyjson_val *values[2];
        fim_status status = fim_json_members(item, names, 2, values, error);
        if (status != FIM_OK) {
            return status;
        }
        const char *pattern = fim_json_text(values[0]);
        status = pattern == NULL ? FIM_ERR_USAGE : fim_exclude_check(pattern);
        if (status == FIM_ERR_USAGE ||
            !fim_json_number(values[1], UINT64_MAX,
                             &report->scan_exclude_hits[report->scan_exclude.count])) {
            return fim_json_invalid(error, "invalid entry in \"scan_exclude\"");
        }
        if (status == FIM_OK) {
            status = fim_text_list_add(&report->scan_exclude, pattern);
        }
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

/* Like the names in a baseline, these are in strictly ascending order. */
static fim_status parse_scan_xattr_names(yyjson_val *list, fim_report *report,
                                         fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return fim_json_invalid(error, "\"scan_xattr_names\" must be a list");
    }
    fim_text_list *names = &report->scan_xattr_names;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        const char *name = fim_json_text(item);
        if (name == NULL || strlen(name) > FIM_XATTR_NAME_MAX ||
            (names->count > 0 && strcmp(names->items[names->count - 1], name) >= 0)) {
            return fim_json_invalid(error, "invalid name in \"scan_xattr_names\"");
        }
        fim_status status = fim_text_list_add(names, name);
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

static fim_status parse_options_differ(yyjson_val *list, fim_report *report,
                                       fim_baseline_error *error) {
    enum { COUNT = sizeof option_names / sizeof option_names[0] };
    if (!yyjson_is_arr(list)) {
        return fim_json_invalid(error, "\"options_differ\" must be a list");
    }
    size_t next = report->is_diff ? 0 : COUNT - 1;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        const char *name = fim_json_text(item);
        size_t found = name == NULL ? COUNT : find_text(option_names, COUNT, name);
        if (found < next || found == COUNT) { /* the order also excludes duplicates */
            return fim_json_invalid(error, "invalid name in \"options_differ\"");
        }
        next = found + 1;
        fim_status status = fim_text_list_add(&report->options_differ, name);
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

static fim_status parse_conditions(yyjson_val *counts, yyjson_val *conditions, fim_report *report,
                                   fim_baseline_error *error) {
    const char *names[FIM_RESULT_COUNT + 1];
    uint64_t numbers[FIM_RESULT_COUNT + 1];
    for (int i = 0; i < FIM_RESULT_COUNT; i++) {
        names[i] = fim_report_count_names[i];
    }
    names[FIM_RESULT_COUNT] = "excluded";
    fim_status status = fim_json_numbers(counts, names, FIM_RESULT_COUNT + 1, numbers, error);
    if (status != FIM_OK) {
        return status;
    }
    memcpy(report->results, numbers, sizeof report->results);
    report->excluded = numbers[FIM_RESULT_COUNT];

    enum { DIFFERENCES, INCOMPLETE, OPTIONS_DIFFER, WITH_STREAMS, N };
    static const char *const condition_names[N] = {"differences", "incomplete", "options_differ",
                                                   "entries_with_streams"};
    yyjson_val *values[N];
    status = fim_json_members(conditions, condition_names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    if (!yyjson_is_bool(values[DIFFERENCES]) || !yyjson_is_bool(values[INCOMPLETE]) ||
        !fim_json_number(values[WITH_STREAMS], UINT64_MAX, &report->entries_with_streams)) {
        return fim_json_invalid(error, "invalid or missing value in \"conditions\"");
    }
    report->differences = yyjson_get_bool(values[DIFFERENCES]);
    report->incomplete = yyjson_get_bool(values[INCOMPLETE]);
    return parse_options_differ(values[OPTIONS_DIFFER], report, error);
}

static fim_status parse_similar_names(yyjson_val *const *values, bool windows, fim_report *report,
                                      fim_baseline_error *error) {
    const char *difference = fim_json_text(values[6]);
    fim_similar_pair *pair = &report->similar[report->similar_count++]; /* the caller made room */
    int kind = FIM_SIMILAR_CASE;
    while (difference != NULL && kind <= FIM_SIMILAR_BOTH &&
           strcmp(fim_similarity_names[kind], difference) != 0) {
        kind++;
    }
    if (difference == NULL || kind > FIM_SIMILAR_BOTH) {
        return fim_json_invalid(error, "unknown or missing \"difference\" in a warning");
    }
    pair->similarity = (fim_similarity)kind;
    fim_status status = copy_relative_path(&values[0], windows, &pair->old_path, error);
    return status == FIM_OK ? copy_relative_path(&values[3], windows, &pair->new_path, error)
                            : status;
}

static fim_status parse_warnings(yyjson_val *list, bool windows, fim_report *report,
                                 fim_baseline_error *error) {
    static const char *const names[] = {"old_path",   "old_path_b64", "old_path_display",
                                        "new_path",   "new_path_b64", "new_path_display",
                                        "difference", "kind"};
    enum { N = sizeof names / sizeof names[0], KIND = N - 1 };
    if (!yyjson_is_arr(list)) {
        return fim_json_invalid(error, "\"warnings\" must be a list");
    }
    size_t count = yyjson_arr_size(list);
    if (count == 0) {
        return FIM_OK;
    }
    report->similar = calloc(count, sizeof *report->similar);
    if (report->similar == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    const struct {
        const char *kind;
        bool *set;
    } simple[] = {{"other_platform", &report->other_platform},
                  {"other_target", &report->other_target},
                  {"different_algorithms", &report->different_algorithms}};
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        yyjson_val *values[N];
        fim_status status = fim_json_members(item, names, N, values, error);
        if (status == FIM_OK && yyjson_equals_str(values[KIND], "similar_names")) {
            status = parse_similar_names(values, windows, report, error);
        } else if (status == FIM_OK) {
            size_t i = 0;
            while (i < sizeof simple / sizeof simple[0] &&
                   !yyjson_equals_str(values[KIND], simple[i].kind)) {
                i++;
            }
            if (i == sizeof simple / sizeof simple[0] || *simple[i].set ||
                yyjson_obj_size(item) != 1) {
                return fim_json_invalid(error, "invalid warning");
            }
            *simple[i].set = true;
        }
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

static bool is_known_field(const fim_report *report, const char *name) {
    enum { COUNT = sizeof field_names / sizeof field_names[0] };
    const fim_baseline_options *options = &report->old.baseline->options;
    return find_text(field_names, COUNT, name) < COUNT ||
           find_text((const char *const *)options->xattr_names, options->xattr_name_count, name) <
               options->xattr_name_count;
}

static fim_status parse_fields(yyjson_val *list, const fim_report *report, fim_finding *finding,
                               fim_baseline_error *error) {
    if (list == NULL) {
        return FIM_OK;
    }
    if (yyjson_arr_size(list) == 0) { /* also if it is not a list */
        return fim_json_invalid(error, "\"fields\" must be a list that is not empty");
    }
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        const char *name = fim_json_text(item);
        if (name == NULL || !is_known_field(report, name) ||
            (strcmp(name, "content") == 0 && finding->result != FIM_RESULT_MODIFIED)) {
            return fim_json_invalid(error, "unknown name in \"fields\"");
        }
        fim_status status = fim_text_list_add(&finding->fields, name);
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

static fim_status parse_stream_change(yyjson_val *object, fim_stream_changes *changes,
                                      fim_baseline_error *error) {
    enum { NAME, NAME_B64, NAME_DISPLAY, CHANGE, OLD_SIZE, NEW_SIZE, N };
    static const char *const names[N] = {"name",   "name_b64", "name_display",
                                         "change", "old_size", "new_size"};
    yyjson_val *values[N];
    fim_status status = fim_json_members(object, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    fim_stream_change change = {0};
    const char *kind = fim_json_text(values[CHANGE]);
    if (kind == NULL || !fim_stream_change_from_name(kind, &change.kind) ||
        (values[OLD_SIZE] == NULL) != (change.kind == FIM_STREAM_ADDED) ||
        (values[NEW_SIZE] == NULL) != (change.kind == FIM_STREAM_REMOVED) ||
        (values[OLD_SIZE] != NULL &&
         !fim_json_number(values[OLD_SIZE], UINT64_MAX, &change.old_size)) ||
        (values[NEW_SIZE] != NULL &&
         !fim_json_number(values[NEW_SIZE], UINT64_MAX, &change.new_size))) {
        return fim_json_invalid(error, "invalid change or size of a stream");
    }
    status = fim_json_stream_name(values[NAME], values[NAME_B64], false, &change.name);
    if (status == FIM_OK) {
        /* Also checks the version for people. */
        free(change.name);
        status = copy_shown_path(&values[NAME], &change.name, error, "invalid name of a stream");
    } else if (status == FIM_ERR_INVALID_PATH) {
        status = fim_json_invalid(error, "invalid name of a stream");
    }
    if (status == FIM_OK && changes->count > 0 &&
        strcmp(changes->items[changes->count - 1].name, change.name) >= 0) {
        status = fim_json_invalid(error, "duplicate stream, or streams out of order");
    }
    if (status == FIM_OK) {
        status = fim_stream_changes_add(changes, &change);
    }
    free(change.name);
    return status;
}

/* The list must be there exactly if "fields" has "streams". */
static fim_status parse_stream_changes(yyjson_val *list, fim_finding *finding,
                                       fim_baseline_error *error) {
    const fim_text_list *fields = &finding->fields;
    bool expected =
        find_text((const char *const *)fields->items, fields->count, "streams") < fields->count;
    if ((yyjson_arr_size(list) > 0) != expected || (list != NULL && !expected)) {
        return fim_json_invalid(error, "\"streams\" does not match \"fields\"");
    }
    fim_status status = FIM_OK;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = expected ? yyjson_arr_iter_next(&iterator) : NULL;
         status == FIM_OK && item != NULL; item = yyjson_arr_iter_next(&iterator)) {
        status = parse_stream_change(item, &finding->streams, error);
    }
    return status;
}

static bool parse_error_name(yyjson_val *value, fim_status *error) {
    const char *name = fim_json_text(value);
    return value == NULL || (name != NULL && fim_error_from_name(name, error));
}

static bool parse_type(yyjson_val *value, fim_file_type *type) {
    const char *name = fim_json_text(value);
    return name != NULL && fim_type_from_name(name, type) && *type != FIM_TYPE_UNKNOWN;
}

/* Whether the parts of a finding are those that its result has. */
static bool is_consistent(const fim_finding *finding) {
    bool has_fields = finding->fields.count > 0;
    bool has_errors = finding->error != FIM_OK || finding->baseline_error != FIM_OK;
    bool has_reason = finding->reason != FIM_REASON_NONE;
    if (finding->type_differs && (finding->result != FIM_RESULT_MODIFIED || has_fields)) {
        return false;
    }
    bool may_have_streams =
        finding->result == FIM_RESULT_MODIFIED || finding->result == FIM_RESULT_RENAMED;
    if (finding->streams.count > 0 && !may_have_streams) {
        return false;
    }
    switch (finding->result) {
    case FIM_RESULT_OK:
        return !has_fields && !has_errors && !has_reason;
    case FIM_RESULT_MODIFIED:
        return (has_fields || finding->type_differs) && !has_errors && !has_reason;
    case FIM_RESULT_METADATA:
        return has_fields && finding->error == FIM_OK && !has_reason;
    case FIM_RESULT_RENAMED:
        return !has_errors && !has_reason;
    case FIM_RESULT_NEW:
        return finding->error == FIM_OK &&
               (finding->reason == FIM_REASON_NO_DIGEST ||
                (!has_reason && !has_fields && finding->baseline_error == FIM_OK));
    case FIM_RESULT_DELETED:
        return !has_fields && finding->error == FIM_OK && !has_reason;
    case FIM_RESULT_CHANGING:
        return !has_fields && finding->error != FIM_OK && finding->baseline_error == FIM_OK;
    case FIM_RESULT_ERROR:
        return !has_fields && (finding->error != FIM_OK || has_reason) &&
               finding->baseline_error == FIM_OK;
    case FIM_RESULT_SKIPPED:
        return !has_fields && finding->error == FIM_OK &&
               has_reason != (finding->baseline_error != FIM_OK);
    case FIM_RESULT_COUNT:
        break;
    }
    return false;
}

static fim_status parse_finding(yyjson_val *object, bool windows, const fim_report *report,
                                fim_finding *finding, fim_baseline_error *error) {
    enum {
        RESULT,
        PATH,
        PATH_B64,
        PATH_DISPLAY,
        OLD_PATH,
        OLD_PATH_B64,
        OLD_PATH_DISPLAY,
        NEW_PATH,
        NEW_PATH_B64,
        NEW_PATH_DISPLAY,
        INFERRED,
        FIELDS,
        STREAMS,
        OLD_TYPE,
        NEW_TYPE,
        ERROR_NAME,
        BASELINE_ERROR,
        REASON,
        N
    };
    static const char *const names[N] = {"result",           "path",
                                         "path_b64",         "path_display",
                                         "old_path",         "old_path_b64",
                                         "old_path_display", "new_path",
                                         "new_path_b64",     "new_path_display",
                                         "inferred",         "fields",
                                         "streams",          "old_type",
                                         "new_type",         "error",
                                         "baseline_error",   "reason"};
    yyjson_val *values[N];
    fim_status status = fim_json_members(object, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    const char *result = fim_json_text(values[RESULT]);
    if (result == NULL || !fim_result_from_name(result, &finding->result)) {
        return fim_json_invalid(error, "unknown or missing \"result\"");
    }
    bool renamed = finding->result == FIM_RESULT_RENAMED;
    for (int i = PATH; i <= INFERRED; i++) {
        if (values[i] != NULL && (i >= OLD_PATH) != renamed) {
            return fim_json_invalid(error, "a path that this result cannot have");
        }
    }
    if (renamed && !yyjson_is_true(values[INFERRED])) {
        return fim_json_invalid(error, "\"inferred\" of a rename must be true");
    }
    status = copy_relative_path(&values[renamed ? NEW_PATH : PATH], windows, &finding->path, error);
    if (status == FIM_OK && renamed) {
        status = copy_relative_path(&values[OLD_PATH], windows, &finding->old_path, error);
    }
    if (status == FIM_OK) {
        status = parse_fields(values[FIELDS], report, finding, error);
    }
    if (status == FIM_OK) {
        status = parse_stream_changes(values[STREAMS], finding, error);
    }
    if (status != FIM_OK) {
        return status;
    }
    if (values[OLD_TYPE] != NULL || values[NEW_TYPE] != NULL) {
        finding->type_differs = true;
        if (!parse_type(values[OLD_TYPE], &finding->old_type) ||
            !parse_type(values[NEW_TYPE], &finding->new_type) ||
            finding->old_type == finding->new_type) {
            return fim_json_invalid(error, "invalid \"old_type\" or \"new_type\"");
        }
    }
    const char *reason = fim_json_text(values[REASON]);
    if (!parse_error_name(values[ERROR_NAME], &finding->error) ||
        !parse_error_name(values[BASELINE_ERROR], &finding->baseline_error) ||
        (values[REASON] != NULL &&
         (reason == NULL || !fim_reason_from_name(reason, &finding->reason)))) {
        return fim_json_invalid(error, "unknown \"error\", \"baseline_error\" or \"reason\"");
    }
    return is_consistent(finding)
               ? FIM_OK
               : fim_json_invalid(error, "the fields do not belong to this result");
}

static fim_status parse_findings(yyjson_val *list, bool windows, fim_report *report,
                                 fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return fim_json_invalid(error, "\"entries\" must be a list");
    }
    fim_findings *findings = &report->findings;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        error->entry = findings->count + 1;
        fim_finding finding = {0};
        fim_status status = parse_finding(item, windows, report, &finding, error);
        if (status == FIM_OK && findings->count > 0 &&
            strcmp(findings->items[findings->count - 1].path, finding.path) >= 0) {
            status = fim_json_invalid(error, "duplicate path, or entries out of order");
        }
        if (status != FIM_OK) {
            fim_finding_free(&finding);
            return status;
        }
        status = fim_findings_add(findings, &finding);
        if (status != FIM_OK) {
            return status;
        }
    }
    error->entry = 0;
    return FIM_OK;
}

/* Compares what the report says about itself with what it contains. */
static fim_status check_claims(const fim_report *report, uint64_t exit_code,
                               fim_baseline_error *error) {
    uint64_t found[FIM_RESULT_COUNT] = {0};
    for (size_t i = 0; i < report->findings.count; i++) {
        found[report->findings.items[i].result]++;
    }
    for (int i = 0; i < FIM_RESULT_COUNT; i++) {
        uint64_t expected =
            i == FIM_RESULT_OK && !report->includes_unchanged ? 0 : report->results[i];
        if (found[i] != expected) {
            return fim_json_invalid(error, "\"counts\" do not match the entries");
        }
    }
    bool differences = found[FIM_RESULT_MODIFIED] + found[FIM_RESULT_METADATA] +
                           found[FIM_RESULT_RENAMED] + found[FIM_RESULT_NEW] +
                           found[FIM_RESULT_DELETED] >
                       0;
    bool incomplete = found[FIM_RESULT_ERROR] + found[FIM_RESULT_CHANGING] > 0 ||
                      report->options_differ.count > 0 || report->entries_with_streams > 0;
    if (report->differences != differences || (incomplete && !report->incomplete)) {
        return fim_json_invalid(error, "\"conditions\" do not match the entries");
    }
    if (exit_code != (uint64_t)report->exit_code) {
        return fim_json_invalid(error, "\"exit_code\" does not match \"conditions\"");
    }
    const fim_baseline *old = report->old.baseline;
    const fim_baseline *new = report->new.baseline;
    if (report->is_diff && new->platform != report->platform) {
        return fim_json_invalid(error, "\"platform\" does not match \"new_baseline\"");
    }
    if (report->other_platform != (old->platform != report->platform) ||
        report->other_target != (!report->is_diff && strcmp(old->root, report->target) != 0) ||
        report->different_algorithms != (report->is_diff && old->algorithm != new->algorithm)) {
        return fim_json_invalid(error, "\"warnings\" do not match the rest");
    }
    return FIM_OK;
}

enum {
    FORMAT,
    VERSION,
    MADE_BY,
    COMMAND,
    STARTED,
    FINISHED,
    HOST,
    PLATFORM_NAME,
    TARGET,
    TARGET_B64,
    TARGET_DISPLAY,
    OLD_BASELINE,
    NEW_BASELINE,
    SCAN_EXCLUDE,
    SCAN_EXCLUDE_ICASE,
    SCAN_XATTR_NAMES,
    INCLUDES_UNCHANGED,
    COUNTS,
    CONDITIONS,
    WARNINGS,
    EXIT_CODE,
    ENTRIES,
    MEMBERS
};

static const char *const member_names[MEMBERS] = {
    [FORMAT] = "format",
    [VERSION] = "version",
    [MADE_BY] = "fim_version",
    [COMMAND] = "command",
    [STARTED] = "started",
    [FINISHED] = "finished",
    [HOST] = "host",
    [PLATFORM_NAME] = "platform",
    [TARGET] = "target",
    [TARGET_B64] = "target_b64",
    [TARGET_DISPLAY] = "target_display",
    [OLD_BASELINE] = "baseline",
    [NEW_BASELINE] = "new_baseline",
    [SCAN_EXCLUDE] = "scan_exclude",
    [SCAN_EXCLUDE_ICASE] = "scan_exclude_icase",
    [SCAN_XATTR_NAMES] = "scan_xattr_names",
    [INCLUDES_UNCHANGED] = "includes_unchanged",
    [COUNTS] = "counts",
    [CONDITIONS] = "conditions",
    [WARNINGS] = "warnings",
    [EXIT_CODE] = "exit_code",
    [ENTRIES] = "entries",
};

/* What the command was and where it ran. */
static fim_status parse_origin(yyjson_val **values, fim_report *report, fim_baseline_error *error) {
    const char *platform = fim_json_text(values[PLATFORM_NAME]);
    report->is_diff = yyjson_equals_str(values[COMMAND], "diff");
    if (!report->is_diff && !yyjson_equals_str(values[COMMAND], "scan")) {
        return fim_json_invalid(error, "unknown or missing \"command\"");
    }
    if (platform == NULL || !fim_platform_from_name(platform, &report->platform)) {
        return fim_json_invalid(error, "unknown or missing \"platform\"");
    }
    fim_status status = parse_time(values[STARTED], report->started, error);
    if (status == FIM_OK) {
        status = parse_time(values[FINISHED], report->finished, error);
    }
    if (status == FIM_OK) {
        status = copy_member(values[MADE_BY], &report->fim_version, error,
                             "invalid or missing \"fim_version\"");
    }
    return status == FIM_OK
               ? copy_member(values[HOST], &report->host, error, "invalid or missing \"host\"")
               : status;
}

/* The members that only one of the two commands has. */
static fim_status parse_special(yyjson_val **values, fim_report *report,
                                fim_baseline_error *error) {
    if (report->is_diff) {
        for (int i = TARGET; i <= SCAN_XATTR_NAMES; i++) {
            if (values[i] != NULL && i != OLD_BASELINE && i != NEW_BASELINE) {
                return fim_json_invalid(error, "a field that only a scan has");
            }
        }
        return parse_source(values[NEW_BASELINE], &report->new, error);
    }
    if (values[NEW_BASELINE] != NULL) {
        return fim_json_invalid(error, "a field that only a comparison has");
    }
    if (!yyjson_is_bool(values[SCAN_EXCLUDE_ICASE])) {
        return fim_json_invalid(error, "invalid or missing \"scan_exclude_icase\"");
    }
    report->scan_exclude_icase = yyjson_get_bool(values[SCAN_EXCLUDE_ICASE]);
    fim_status status =
        copy_shown_path(&values[TARGET], &report->target, error, "invalid or missing \"target\"");
    if (status == FIM_OK) {
        status = parse_scan_exclude(values[SCAN_EXCLUDE], report, error);
    }
    return status == FIM_OK ? parse_scan_xattr_names(values[SCAN_XATTR_NAMES], report, error)
                            : status;
}

static fim_status parse_document(yyjson_val *root, fim_report *report, fim_baseline_error *error) {
    /* These come first, so that a later version is recognised whatever fields it has. */
    if (!yyjson_equals_str(yyjson_obj_get(root, "format"), FIM_REPORT_FORMAT)) {
        return fim_json_invalid(error, "not a FIM report");
    }
    uint64_t number;
    if (!fim_json_number(yyjson_obj_get(root, "version"), UINT64_MAX, &number) || number != 1) {
        return fim_json_invalid(error, "unsupported format version");
    }
    yyjson_val *values[MEMBERS];
    fim_status status = fim_json_members(root, member_names, MEMBERS, values, error);
    if (status == FIM_OK) {
        status = parse_origin(values, report, error);
    }
    if (status == FIM_OK) {
        status = parse_source(values[OLD_BASELINE], &report->old, error);
    }
    if (status == FIM_OK) {
        status = parse_special(values, report, error);
    }
    if (status == FIM_OK) {
        status = parse_conditions(values[COUNTS], values[CONDITIONS], report, error);
    }
    if (status != FIM_OK) {
        return status;
    }
    if (!yyjson_is_bool(values[INCLUDES_UNCHANGED])) {
        return fim_json_invalid(error, "invalid or missing \"includes_unchanged\"");
    }
    report->includes_unchanged = yyjson_get_bool(values[INCLUDES_UNCHANGED]);
    report->exit_code = fim_report_exit_code(report->differences, report->incomplete);
    bool windows = report->platform == FIM_PLATFORM_WINDOWS &&
                   report->old.baseline->platform == FIM_PLATFORM_WINDOWS;
    status = parse_warnings(values[WARNINGS], windows, report, error);
    if (status == FIM_OK) {
        status = parse_findings(values[ENTRIES], windows, report, error);
    }
    if (status == FIM_OK && !fim_json_number(values[EXIT_CODE], UINT64_MAX, &number)) {
        status = fim_json_invalid(error, "invalid or missing \"exit_code\"");
    }
    return status == FIM_OK ? check_claims(report, number, error) : status;
}

fim_status fim_report_recognise(const char *data, size_t size, bool *is_report) {
    yyjson_doc *doc;
    fim_baseline_error ignored;
    *is_report = false;
    fim_status status = fim_json_read(data, size, &doc, &ignored);
    if (status != FIM_OK) {
        return status == FIM_ERR_NO_MEMORY ? status : FIM_OK;
    }
    *is_report =
        yyjson_equals_str(yyjson_obj_get(yyjson_doc_get_root(doc), "format"), FIM_REPORT_FORMAT);
    yyjson_doc_free(doc);
    return FIM_OK;
}

fim_status fim_report_parse(const char *data, size_t size, fim_report *report,
                            fim_baseline_error *error) {
    *report = (fim_report){0};
    *error = (fim_baseline_error){0};
    yyjson_doc *doc;
    fim_status status = fim_json_read(data, size, &doc, error);
    if (status != FIM_OK) {
        return status;
    }
    status = parse_document(yyjson_doc_get_root(doc), report, error);
    yyjson_doc_free(doc);
    if (status != FIM_OK) {
        fim_report_free(report);
    }
    return status;
}
