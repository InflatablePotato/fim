/* SPDX-License-Identifier: Apache-2.0 */
#include "baseline/compare.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    fim_exclude *exclude;
    uint64_t hits;
} scan_pattern;

/* Entries that could be the two sides of a rename. */
typedef struct {
    size_t finding;
    const fim_entry *old;
} deleted_file;

typedef struct {
    size_t finding;
    fim_entry now;
} new_file;

struct fim_comparison {
    fim_compare_options options;
    size_t next; /* the first baseline entry that has not been compared */
    fim_compare_totals totals;
    scan_pattern *patterns;
    /* Directories whose contents were not seen, so that nothing below them counts as deleted. In
     * ascending order, because the objects arrive that way. */
    char **unseen;
    size_t unseen_count;
    size_t unseen_capacity;
    fim_findings findings;
    uint64_t *sizes; /* of the files that can have been renamed, in ascending order */
    size_t size_count;
    deleted_file *deleted;
    size_t deleted_count;
    size_t deleted_capacity;
    new_file *created;
    size_t created_count;
    size_t created_capacity;
    fim_similar_pair *similar;
    size_t similar_count;
};

/* Whether a result means that the scan is not a full check. */
typedef enum { CHECKED, NOT_CHECKED } coverage;

/* Adds a finding about path. Takes over finding->fields. */
static fim_status report(fim_comparison *c, coverage covered, const char *path,
                         fim_finding finding) {
    c->totals.results[finding.result]++;
    switch (finding.result) {
    case FIM_RESULT_MODIFIED:
    case FIM_RESULT_METADATA:
    case FIM_RESULT_RENAMED:
    case FIM_RESULT_NEW:
    case FIM_RESULT_DELETED:
        c->totals.differences = true;
        break;
    default:
        break;
    }
    if (covered == NOT_CHECKED) {
        c->totals.incomplete = true;
    }
    if (finding.result == FIM_RESULT_OK && !c->options.keep_unchanged) {
        return FIM_OK;
    }
    fim_status status = fim_copy_text(path, &finding.path);
    if (status != FIM_OK) {
        fim_finding_free(&finding);
        return status;
    }
    return fim_findings_add(&c->findings, &finding);
}

static bool same_xattr_names(const fim_compare_options *options) {
    const fim_baseline_options *old = &options->baseline->options;
    bool same = old->xattr_name_count == options->xattr_name_count;
    for (size_t i = 0; same && i < old->xattr_name_count; i++) {
        same = strcmp(old->xattr_names[i], options->xattr_names[i]) == 0;
    }
    return same;
}

static int compare_sizes(const void *left, const void *right) {
    const uint64_t *a = left;
    const uint64_t *b = right;
    return (*a > *b) - (*a < *b);
}

/* Empty files say nothing: there are many, and all have the same hash. */
static bool can_be_renamed(const fim_entry *entry) {
    return entry->status == FIM_ENTRY_OK && entry->hash != NULL && entry->has_size &&
           entry->size > 0;
}

static fim_status collect_sizes(fim_comparison *c) {
    const fim_baseline *baseline = c->options.baseline;
    if (baseline->entry_count == 0 || c->options.ignore_content) {
        return FIM_OK;
    }
    c->sizes = calloc(baseline->entry_count, sizeof *c->sizes);
    if (c->sizes == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    for (size_t i = 0; i < baseline->entry_count; i++) {
        if (can_be_renamed(&baseline->entries[i])) {
            c->sizes[c->size_count++] = baseline->entries[i].size;
        }
    }
    qsort(c->sizes, c->size_count, sizeof *c->sizes, compare_sizes);
    return FIM_OK;
}

fim_status fim_compare_new(const fim_compare_options *options, fim_comparison **comparison) {
    *comparison = NULL;
    fim_comparison *c = calloc(1, sizeof *c);
    if (c == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    c->options = *options;
    /* What cannot be compared must not look like a full check. */
    c->totals.xattr_names_differ = !same_xattr_names(options);
    c->totals.incomplete = options->incomplete || c->totals.xattr_names_differ;
    fim_status status = collect_sizes(c);
    if (status == FIM_OK && options->pattern_count > 0) {
        c->patterns = calloc(options->pattern_count, sizeof *c->patterns);
        status = c->patterns == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    }
    for (size_t i = 0; status == FIM_OK && i < options->pattern_count; i++) {
        status = fim_exclude_new(&options->patterns[i], 1, options->patterns_ignore_case,
                                 &c->patterns[i].exclude);
    }
    if (status != FIM_OK) {
        fim_compare_free(c);
        return status;
    }
    *comparison = c;
    return FIM_OK;
}

void fim_compare_free(fim_comparison *c) {
    if (c == NULL) {
        return;
    }
    for (size_t i = 0; c->patterns != NULL && i < c->options.pattern_count; i++) {
        fim_exclude_free(c->patterns[i].exclude);
    }
    free(c->patterns);
    for (size_t i = 0; i < c->unseen_count; i++) {
        free(c->unseen[i]);
    }
    free(c->unseen);
    fim_findings_free(&c->findings);
    free(c->sizes);
    free(c->deleted);
    for (size_t i = 0; i < c->created_count; i++) {
        fim_entry_free(&c->created[i].now);
    }
    free(c->created);
    for (size_t i = 0; i < c->similar_count; i++) {
        free(c->similar[i].old_path);
        free(c->similar[i].new_path);
    }
    free(c->similar);
    free(c);
}

const fim_compare_totals *fim_compare_get_totals(const fim_comparison *c) {
    return &c->totals;
}

fim_findings *fim_compare_findings(fim_comparison *c) {
    return &c->findings;
}

const fim_similar_pair *fim_compare_similar(const fim_comparison *c, size_t *count) {
    *count = c->similar_count;
    return c->similar;
}

uint64_t fim_compare_pattern_hits(const fim_comparison *c, size_t index) {
    return c->patterns[index].hits;
}

static fim_status add_unseen(fim_comparison *c, const char *path) {
    if (c->unseen_count == c->unseen_capacity) {
        size_t grown = c->unseen_capacity == 0 ? 16 : c->unseen_capacity * 2;
        char **unseen =
            grown > SIZE_MAX / sizeof *unseen ? NULL : realloc(c->unseen, grown * sizeof *unseen);
        if (unseen == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        c->unseen = unseen;
        c->unseen_capacity = grown;
    }
    fim_status status = fim_copy_text(path, &c->unseen[c->unseen_count]);
    if (status == FIM_OK) {
        c->unseen_count++;
    }
    return status;
}

static int compare_text(const void *key, const void *element) {
    return strcmp(key, *(char *const *)element);
}

static bool is_unseen(const fim_comparison *c, const char *directory) {
    return c->unseen_count > 0 &&
           bsearch(directory, c->unseen, c->unseen_count, sizeof *c->unseen, compare_text) != NULL;
}

static bool is_below_unseen(const fim_comparison *c, char *path) {
    bool found = false;
    for (char *slash = strchr(path, '/'); !found && slash != NULL; slash = strchr(slash + 1, '/')) {
        *slash = '\0';
        found = is_unseen(c, path);
        *slash = '/';
    }
    return found;
}

/*
 * Tests a path and its parents against each pattern of this scan, and counts the hits. path is
 * changed for a moment.
 */
static bool count_pattern_hits(fim_comparison *c, char *path, bool is_directory) {
    bool any = false;
    for (size_t i = 0; i < c->options.pattern_count; i++) {
        if (fim_exclude_matches_below(c->patterns[i].exclude, path, is_directory)) {
            c->patterns[i].hits++;
            any = true;
        }
    }
    return any;
}

/* For an entry that was an error. Its content was never known, so the scan is not a full check. */
static fim_status report_recorded_error(fim_comparison *c, const fim_entry *old,
                                        fim_result result) {
    return report(c, NOT_CHECKED, old->path,
                  (fim_finding){.result = result, .baseline_error = old->error});
}

/* Remembers the last finding as one side of a possible rename. */
static fim_status add_deleted(fim_comparison *c, const fim_entry *old) {
    if (c->deleted_count == c->deleted_capacity) {
        size_t grown = c->deleted_capacity == 0 ? 16 : c->deleted_capacity * 2;
        deleted_file *files =
            grown > SIZE_MAX / sizeof *files ? NULL : realloc(c->deleted, grown * sizeof *files);
        if (files == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        c->deleted = files;
        c->deleted_capacity = grown;
    }
    c->deleted[c->deleted_count++] = (deleted_file){c->findings.count - 1, old};
    return FIM_OK;
}

/* Like add_deleted. Moves *now only on success. */
static fim_status add_created(fim_comparison *c, fim_entry *now) {
    if (c->created_count == c->created_capacity) {
        size_t grown = c->created_capacity == 0 ? 16 : c->created_capacity * 2;
        new_file *files =
            grown > SIZE_MAX / sizeof *files ? NULL : realloc(c->created, grown * sizeof *files);
        if (files == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        c->created = files;
        c->created_capacity = grown;
    }
    c->created[c->created_count++] = (new_file){c->findings.count - 1, *now};
    *now = (fim_entry){0};
    return FIM_OK;
}

/* A baseline entry that the walk did not visit. */
static fim_status report_missing(fim_comparison *c, const fim_entry *old) {
    char *path; /* a copy that can be cut at each slash */
    fim_status status = fim_copy_text(old->path, &path);
    if (status != FIM_OK) {
        return status;
    }
    bool excluded = count_pattern_hits(c, path, old->type == FIM_TYPE_DIRECTORY);
    bool unseen = !excluded && is_below_unseen(c, path);
    free(path);

    if (excluded) {
        return report(
            c, NOT_CHECKED, old->path,
            (fim_finding){.result = FIM_RESULT_SKIPPED, .reason = FIM_REASON_EXCLUDED_BY_SCAN});
    }
    if (unseen) {
        return report(c, NOT_CHECKED, old->path,
                      (fim_finding){.result = FIM_RESULT_ERROR, .reason = FIM_REASON_NOT_CHECKED});
    }
    if (c->options.is_covered != NULL && !c->options.is_covered(c->options.context, old)) {
        return report(
            c, NOT_CHECKED, old->path,
            (fim_finding){.result = FIM_RESULT_SKIPPED, .reason = FIM_REASON_NOT_COVERED});
    }
    if (old->status == FIM_ENTRY_ERROR) {
        return report_recorded_error(c, old, FIM_RESULT_DELETED);
    }
    status = report(c, CHECKED, old->path, (fim_finding){.result = FIM_RESULT_DELETED});
    return status == FIM_OK && can_be_renamed(old) ? add_deleted(c, old) : status;
}

/* Reports entries before path, and returns the one for path itself, or NULL. */
static fim_status advance(fim_comparison *c, const char *path, const fim_entry **old) {
    const fim_baseline *baseline = c->options.baseline;
    *old = NULL;
    while (c->next < baseline->entry_count) {
        const fim_entry *entry = &baseline->entries[c->next];
        int order = strcmp(entry->path, path);
        if (order > 0) {
            break;
        }
        c->next++;
        if (order == 0) {
            *old = entry;
            break;
        }
        fim_status status = report_missing(c, entry);
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

static fim_status report_type_change(fim_comparison *c, const fim_entry *old, fim_file_type type,
                                     coverage covered) {
    return report(c, covered, old->path,
                  (fim_finding){.result = FIM_RESULT_MODIFIED,
                                .type_differs = true,
                                .old_type = old->type,
                                .new_type = type});
}

static bool same_text(const char *a, const char *b) {
    return a == NULL || b == NULL ? a == b : strcmp(a, b) == 0;
}

/* Remembers the first failure, so that a list of fields needs only one check. */
typedef struct {
    fim_text_list fields;
    fim_status status;
} field_list;

static void add_field(field_list *list, bool differs, const char *name) {
    if (differs && list->status == FIM_OK) {
        list->status = fim_text_list_add(&list->fields, name);
    }
}

static const char *find_xattr(const fim_entry *entry, const char *name) {
    for (size_t i = 0; i < entry->xattr_count; i++) {
        if (strcmp(entry->xattrs[i].name, name) == 0) {
            return entry->xattrs[i].value;
        }
    }
    return NULL;
}

static bool was_collected(const fim_baseline_options *options, const char *name) {
    size_t i = 0;
    while (i < options->xattr_name_count && strcmp(options->xattr_names[i], name) != 0) {
        i++;
    }
    return i < options->xattr_name_count;
}

/* Compares the attributes that both sides collected. need_both is as in compare_metadata. */
static void compare_xattrs(const fim_comparison *c, const fim_entry *old, const fim_entry *now,
                           bool need_both, field_list *list) {
    for (size_t i = 0; i < c->options.xattr_name_count; i++) {
        const char *name = c->options.xattr_names[i];
        if (!was_collected(&c->options.baseline->options, name)) {
            continue;
        }
        if (old->has_xattrs && now->has_xattrs) {
            add_field(list, !same_text(find_xattr(old, name), find_xattr(now, name)), name);
        } else {
            /* Only one of them is on a filesystem that has attributes. */
            add_field(list, need_both && old->has_xattrs != now->has_xattrs, name);
        }
    }
}

/*
 * Lists the metadata that differs. On the platform of the baseline, a field that only one side has
 * is a difference; elsewhere it is one that the platform does not have. If one side is an error, a
 * field can also be missing because it could not be read. The size matters only if there are no
 * hashes to compare.
 */
static void compare_metadata(const fim_comparison *c, const fim_entry *old, const fim_entry *now,
                             field_list *list) {
    bool same_platform = c->options.baseline->platform == c->options.platform;
    bool with_error = old->status != FIM_ENTRY_OK || now->status != FIM_ENTRY_OK;
    bool need_both = same_platform && !with_error;
    bool size_matters = with_error || c->options.ignore_content;
    if (old->type != FIM_TYPE_DIRECTORY) { /* adding a file to a directory changes these */
        add_field(list, size_matters && old->has_size && now->has_size && old->size != now->size,
                  "size");
        bool both = old->has_mtime && now->has_mtime;
        add_field(list,
                  both ? old->mtime_ns != now->mtime_ns
                       : need_both && old->has_mtime != now->has_mtime,
                  "mtime");
        both = old->has_nlink && now->has_nlink;
        add_field(list,
                  both ? old->nlink != now->nlink : need_both && old->has_nlink != now->has_nlink,
                  "nlink");
    }
    if (old->has_mode && now->has_mode) {
        add_field(list, old->mode != now->mode, "mode");
        add_field(list, old->uid != now->uid, "uid");
        add_field(list, old->gid != now->gid, "gid");
    } else {
        add_field(list, need_both && old->has_mode != now->has_mode, "mode");
    }
    if (same_platform) {
        bool both = old->owner_sid != NULL && now->owner_sid != NULL;
        add_field(list, (both || need_both) && !same_text(old->owner_sid, now->owner_sid),
                  "owner_sid");
        both = old->has_win_attrs && now->has_win_attrs;
        add_field(list,
                  both ? old->win_attrs != now->win_attrs
                       : need_both && old->has_win_attrs != now->has_win_attrs,
                  "win_attrs");
    }
    compare_xattrs(c, old, now, need_both, list);
    /* For anything but a link, this is where a link that was followed leads. */
    if (old->type != FIM_TYPE_SYMLINK && !with_error) {
        add_field(list, !same_text(old->link_target, now->link_target), "link_target");
    }
}

/* Names what happened to one stream. One of the two can be NULL. */
static fim_status add_stream_change(fim_stream_changes *changes, const fim_stream *old,
                                    const fim_stream *now) {
    fim_stream_change change = {.name = old != NULL ? old->name : now->name,
                                .kind = FIM_STREAM_CHANGED,
                                .old_size = old != NULL ? old->size : 0,
                                .new_size = now != NULL ? now->size : 0};
    if (old == NULL) {
        change.kind = FIM_STREAM_ADDED;
    } else if (now == NULL) {
        change.kind = FIM_STREAM_REMOVED;
    }
    return fim_stream_changes_add(changes, &change);
}

/*
 * Compares the alternate data streams, which are content. If only one side has the field, nobody
 * looked on the other, and what is not compared must not look like a full check.
 */
static void compare_streams(fim_comparison *c, const fim_entry *old, const fim_entry *now,
                            fim_stream_changes *changes, field_list *list) {
    if (old->has_streams != now->has_streams) {
        c->totals.streams_not_compared++;
        c->totals.incomplete = true;
        return;
    }
    size_t i = 0;
    size_t j = 0;
    while (list->status == FIM_OK && (i < old->stream_count || j < now->stream_count)) {
        const fim_stream *a = i < old->stream_count ? &old->streams[i] : NULL;
        const fim_stream *b = j < now->stream_count ? &now->streams[j] : NULL;
        int order = a == NULL ? 1 : b == NULL ? -1 : strcmp(a->name, b->name);
        i += order <= 0 ? 1 : 0;
        j += order >= 0 ? 1 : 0;
        bool same = order == 0 && a->size == b->size &&
                    (c->options.ignore_content || strcmp(a->hash, b->hash) == 0);
        if (!same) {
            list->status = add_stream_change(changes, order <= 0 ? a : NULL, order >= 0 ? b : NULL);
        }
    }
    add_field(list, changes->count > 0, "streams");
}

static fim_status report_fields(fim_comparison *c, const char *path, fim_finding finding,
                                field_list *list) {
    if (list->status != FIM_OK) {
        fim_text_list_free(&list->fields);
        fim_finding_free(&finding);
        return list->status;
    }
    finding.fields = list->fields;
    return report(c,
                  finding.baseline_error == FIM_OK || finding.reason == FIM_REASON_NO_DIGEST
                      ? CHECKED
                      : NOT_CHECKED,
                  path, finding);
}

/* Both descriptions are complete. */
static fim_status compare_entries(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    if (old->type != now->type) {
        return report_type_change(c, old, now->type, CHECKED);
    }
    field_list list = {.status = FIM_OK};
    if (old->type == FIM_TYPE_REGULAR && !c->options.ignore_content) {
        add_field(&list, !same_text(old->hash, now->hash), "content");
    } else if (old->type == FIM_TYPE_SYMLINK) {
        add_field(&list, !same_text(old->link_target, now->link_target), "link_target");
    }
    fim_finding modified = {.result = FIM_RESULT_MODIFIED};
    compare_streams(c, old, now, &modified.streams, &list);
    if (list.status != FIM_OK || list.fields.count > 0) {
        return report_fields(c, old->path, modified, &list);
    }
    compare_metadata(c, old, now, &list);
    fim_result result = list.fields.count == 0 ? FIM_RESULT_OK : FIM_RESULT_METADATA;
    return report_fields(c, old->path, (fim_finding){.result = result}, &list);
}

static fim_status report_unreadable(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    bool changing = fim_status_is_change(now->error);
    return report(
        c, NOT_CHECKED, now->path,
        (fim_finding){.result = changing ? FIM_RESULT_CHANGING : FIM_RESULT_ERROR,
                      .reason = old == NULL ? FIM_REASON_NOT_IN_BASELINE : FIM_REASON_NONE,
                      .error = now->error});
}

static fim_status report_skipped(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    bool by_design = old->status == FIM_ENTRY_SKIPPED; /* there is nothing to compare with */
    return report(c, by_design ? CHECKED : NOT_CHECKED, old->path,
                  (fim_finding){.result = FIM_RESULT_SKIPPED,
                                .reason = now->reason == FIM_SKIP_PLACEHOLDER
                                              ? FIM_REASON_PLACEHOLDER
                                              : FIM_REASON_PSEUDO_FS});
}

/* old was an error. Its content is unknown, but usually not its metadata. */
static fim_status classify_error(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    /* It was listed but then not found, so whether it is gone is not certain. A followed link that
     * leads nowhere is different: it was not found when the baseline was made either. */
    if (now->status == FIM_ENTRY_ERROR && now->error == FIM_ERR_NOT_FOUND &&
        old->error != FIM_ERR_NOT_FOUND) {
        return report_unreadable(c, old, now);
    }
    bool readable = now->status == FIM_ENTRY_OK;
    if (old->type != now->type && old->type != FIM_TYPE_UNKNOWN && now->type != FIM_TYPE_UNKNOWN) {
        return report_type_change(c, old, now->type, readable ? CHECKED : NOT_CHECKED);
    }
    field_list list = {.status = FIM_OK};
    if (now->status != FIM_ENTRY_SKIPPED) {
        compare_metadata(c, old, now, &list);
    }
    fim_finding finding = {.result = FIM_RESULT_METADATA, .baseline_error = old->error};
    if (readable) {
        finding.result = FIM_RESULT_NEW;
        finding.reason = FIM_REASON_NO_DIGEST;
    } else if (list.fields.count == 0) {
        finding.result = FIM_RESULT_SKIPPED;
    }
    return report_fields(c, old->path, finding, &list);
}

/* *now is moved if it could be the other side of a rename. */
static fim_status report_new(fim_comparison *c, fim_entry *now) {
    fim_status status = report(c, CHECKED, now->path, (fim_finding){.result = FIM_RESULT_NEW});
    bool candidate = !c->options.ignore_content && can_be_renamed(now);
    return status == FIM_OK && candidate ? add_created(c, now) : status;
}

/* Classifies an object that is not excluded. old is NULL if it is not in the baseline. */
static fim_status classify(fim_comparison *c, const fim_entry *old, fim_entry *now) {
    if (old != NULL && old->status == FIM_ENTRY_ERROR) {
        return classify_error(c, old, now);
    }
    if (now->status == FIM_ENTRY_ERROR) {
        return report_unreadable(c, old, now);
    }
    if (old == NULL) {
        return report_new(c, now);
    }
    if (now->status == FIM_ENTRY_SKIPPED) {
        return report_skipped(c, old, now);
    }
    if (old->status == FIM_ENTRY_OK) {
        return compare_entries(c, old, now);
    }
    if (now->type != FIM_TYPE_REGULAR) { /* only regular files are skipped */
        return report_type_change(c, old, now->type, CHECKED);
    }
    return report(c, CHECKED, now->path,
                  (fim_finding){.result = FIM_RESULT_NEW, .reason = FIM_REASON_NO_DIGEST});
}

static fim_status next_excluded_by_baseline(fim_comparison *c, const fim_compare_object *object,
                                            const fim_entry *old) {
    if (object->type == FIM_TYPE_DIRECTORY) {
        fim_status status = add_unseen(c, object->path);
        if (status != FIM_OK) {
            return status;
        }
    }
    if (old == NULL) {
        c->totals.excluded++;
        return FIM_OK;
    }
    if (old->status == FIM_ENTRY_ERROR) {
        return report_recorded_error(c, old, FIM_RESULT_SKIPPED);
    }
    /* A pattern such as "cache/" covers a directory, but not the file that was there before. The
     * baseline itself is excluded as a file, but not a directory that was in its place. */
    if (object->type != FIM_TYPE_UNKNOWN && old->type != object->type) {
        return report_type_change(c, old, object->type, CHECKED);
    }
    return report(
        c, NOT_CHECKED, old->path,
        (fim_finding){.result = FIM_RESULT_ERROR, .reason = FIM_REASON_EXCLUDED_BY_BASELINE});
}

static fim_status next_excluded_by_scan(fim_comparison *c, const fim_compare_object *object) {
    char *path;
    fim_status status = fim_copy_text(object->path, &path);
    if (status != FIM_OK) {
        return status;
    }
    (void)count_pattern_hits(c, path, object->type == FIM_TYPE_DIRECTORY);
    free(path);
    return report(
        c, NOT_CHECKED, object->path,
        (fim_finding){.result = FIM_RESULT_SKIPPED, .reason = FIM_REASON_EXCLUDED_BY_SCAN});
}

/* Tells whether the content of a new file can be that of a file in the baseline. */
static bool may_be_renamed(const fim_comparison *c, const fim_compare_object *object) {
    return object->type == FIM_TYPE_REGULAR && object->has_size && c->size_count > 0 &&
           bsearch(&object->size, c->sizes, c->size_count, sizeof *c->sizes, compare_sizes) != NULL;
}

fim_status fim_compare_next(fim_comparison *c, const fim_compare_object *object) {
    const fim_entry *old;
    fim_status status = advance(c, object->path, &old);
    if (status != FIM_OK) {
        return status;
    }
    switch (object->excluded) {
    case FIM_EXCLUDED:
        return next_excluded_by_baseline(c, object, old);
    case FIM_EXCLUDED_EXTRA:
        return next_excluded_by_scan(c, object);
    case FIM_NOT_EXCLUDED:
        break;
    }

    if (object->not_covered && old == NULL) {
        return report(
            c, NOT_CHECKED, object->path,
            (fim_finding){.result = FIM_RESULT_SKIPPED, .reason = FIM_REASON_NOT_COVERED});
    }

    /* Also reads a file without a baseline digest, to find out whether it can be read now. */
    bool for_rename = old == NULL && may_be_renamed(c, object);
    bool read_content =
        for_rename ||
        (old != NULL && (object->type == FIM_TYPE_DIRECTORY ||
                         (object->type == FIM_TYPE_REGULAR &&
                          (old->status != FIM_ENTRY_OK || old->type == FIM_TYPE_REGULAR))));
    fim_entry now;
    status = object->record(object->context, read_content, &now);
    if (status != FIM_OK) {
        return status;
    }
    if (for_rename && now.status == FIM_ENTRY_ERROR && now.type == FIM_TYPE_REGULAR &&
        fim_status_is_change(now.error)) {
        now.status = FIM_ENTRY_OK; /* certainly new, and without a digest there is no rename */
    }
    /* An object that changed could have been a directory a moment ago. */
    bool unseen = object->limit != FIM_ENTERED ||
                  (now.status == FIM_ENTRY_ERROR &&
                   (now.type == FIM_TYPE_DIRECTORY || now.type == FIM_TYPE_UNKNOWN ||
                    fim_status_is_change(now.error)));
    if (unseen) {
        status = add_unseen(c, object->path);
    }
    if (status == FIM_OK) {
        status = classify(c, old, &now);
    }
    fim_entry_free(&now);
    return status;
}

typedef struct {
    char *key;
    size_t finding;
} keyed_finding;

static int compare_keys(const void *left, const void *right) {
    const keyed_finding *a = left;
    const keyed_finding *b = right;
    int order = strcmp(a->key, b->key);
    return order != 0 ? order : (a->finding > b->finding) - (a->finding < b->finding);
}

/* Lists the findings with this result, sorted by fim_similar_key. The caller frees the keys. */
static fim_status collect_keys(const fim_comparison *c, fim_result result, keyed_finding **keys,
                               size_t *count) {
    *count = 0;
    *keys = calloc((size_t)c->totals.results[result] + 1, sizeof **keys);
    if (*keys == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    for (size_t i = 0; i < c->findings.count; i++) {
        const fim_finding *finding = &c->findings.items[i];
        if (finding->result != result || finding->reason == FIM_REASON_NO_DIGEST) {
            continue;
        }
        char *key;
        fim_status status = fim_similar_key(finding->path, &key);
        if (status != FIM_OK) {
            return status;
        }
        if (key != NULL) {
            (*keys)[(*count)++] = (keyed_finding){key, i};
        }
    }
    qsort(*keys, *count, sizeof **keys, compare_keys);
    return FIM_OK;
}

static size_t count_same_key(const keyed_finding *keys, size_t start, size_t count) {
    size_t end = start + 1;
    while (end < count && strcmp(keys[start].key, keys[end].key) == 0) {
        end++;
    }
    return end - start;
}

static fim_status add_similar(fim_comparison *c, size_t old_finding, size_t new_finding) {
    fim_similar_pair *pair = &c->similar[c->similar_count++]; /* the caller made room */
    const char *old_path = c->findings.items[old_finding].path;
    const char *new_path = c->findings.items[new_finding].path;
    fim_status status = fim_copy_text(old_path, &pair->old_path);
    if (status == FIM_OK) {
        status = fim_copy_text(new_path, &pair->new_path);
    }
    return status == FIM_OK ? fim_similar_compare(old_path, new_path, &pair->similarity) : status;
}

/* Names each path at least once, but not every combination, which could be very many. */
static fim_status pair_keys(fim_comparison *c, const keyed_finding *deleted, size_t deleted_count,
                            const keyed_finding *created, size_t created_count) {
    if (deleted_count == 0 || created_count == 0) {
        return FIM_OK;
    }
    c->similar = calloc(deleted_count + created_count, sizeof *c->similar);
    if (c->similar == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    fim_status status = FIM_OK;
    size_t i = 0;
    size_t j = 0;
    while (status == FIM_OK && i < deleted_count && j < created_count) {
        int order = strcmp(deleted[i].key, created[j].key);
        if (order != 0) {
            i += order < 0 ? 1 : 0;
            j += order > 0 ? 1 : 0;
            continue;
        }
        size_t left = count_same_key(deleted, i, deleted_count);
        size_t right = count_same_key(created, j, created_count);
        for (size_t k = 0; status == FIM_OK && (k < left || k < right); k++) {
            status = add_similar(c, deleted[i + (k < left ? k : left - 1)].finding,
                                 created[j + (k < right ? k : right - 1)].finding);
        }
        i += left;
        j += right;
    }
    return status;
}

static void free_keys(keyed_finding *keys, size_t count) {
    for (size_t i = 0; i < count; i++) {
        free(keys[i].key);
    }
    free(keys);
}

static fim_status find_similar(fim_comparison *c) {
    fim_platform old_platform = c->options.baseline->platform;
    if (old_platform == c->options.platform && old_platform != FIM_PLATFORM_MACOS) {
        return FIM_OK;
    }
    keyed_finding *deleted = NULL;
    keyed_finding *created = NULL;
    size_t deleted_count = 0;
    size_t created_count = 0;
    fim_status status = collect_keys(c, FIM_RESULT_DELETED, &deleted, &deleted_count);
    if (status == FIM_OK) {
        status = collect_keys(c, FIM_RESULT_NEW, &created, &created_count);
    }
    if (status == FIM_OK) {
        status = pair_keys(c, deleted, deleted_count, created, created_count);
    }
    free_keys(created, created_count);
    free_keys(deleted, deleted_count);
    return status;
}

static int compare_deleted(const void *left, const void *right) {
    return strcmp(((const deleted_file *)left)->old->hash,
                  ((const deleted_file *)right)->old->hash);
}

static int compare_created(const void *left, const void *right) {
    return strcmp(((const new_file *)left)->now.hash, ((const new_file *)right)->now.hash);
}

/* Turns the creation into a rename, and marks the deletion for removal by freeing its path. */
static fim_status merge_rename(fim_comparison *c, const deleted_file *deleted,
                               const new_file *created) {
    fim_similarity similarity;
    fim_status status = fim_similar_compare(deleted->old->path, created->now.path, &similarity);
    if (status != FIM_OK || similarity != FIM_SIMILAR_NO) {
        return status; /* these always stay two findings, spec section 6.1 */
    }
    field_list list = {.status = FIM_OK};
    fim_stream_changes streams = {0};
    compare_streams(c, deleted->old, &created->now, &streams, &list);
    compare_metadata(c, deleted->old, &created->now, &list);
    if (list.status != FIM_OK) {
        fim_text_list_free(&list.fields);
        fim_stream_changes_free(&streams);
        return list.status;
    }
    fim_finding *gone = &c->findings.items[deleted->finding];
    fim_finding *renamed = &c->findings.items[created->finding];
    renamed->result = FIM_RESULT_RENAMED;
    renamed->old_path = gone->path;
    renamed->fields = list.fields;
    renamed->streams = streams;
    gone->path = NULL;
    c->totals.results[FIM_RESULT_DELETED]--;
    c->totals.results[FIM_RESULT_NEW]--;
    c->totals.results[FIM_RESULT_RENAMED]++;
    return FIM_OK;
}

static fim_status infer_renames(fim_comparison *c) {
    if (c->deleted_count == 0 || c->created_count == 0) {
        return FIM_OK;
    }
    qsort(c->deleted, c->deleted_count, sizeof *c->deleted, compare_deleted);
    qsort(c->created, c->created_count, sizeof *c->created, compare_created);
    fim_status status = FIM_OK;
    size_t i = 0;
    size_t j = 0;
    while (status == FIM_OK && i < c->deleted_count && j < c->created_count) {
        int order = strcmp(c->deleted[i].old->hash, c->created[j].now.hash);
        if (order != 0) {
            i += order < 0 ? 1 : 0;
            j += order > 0 ? 1 : 0;
            continue;
        }
        size_t next_i = i + 1;
        size_t next_j = j + 1;
        while (next_i < c->deleted_count &&
               compare_deleted(&c->deleted[i], &c->deleted[next_i]) == 0) {
            next_i++;
        }
        while (next_j < c->created_count &&
               compare_created(&c->created[j], &c->created[next_j]) == 0) {
            next_j++;
        }
        if (next_i == i + 1 && next_j == j + 1) {
            status = merge_rename(c, &c->deleted[i], &c->created[j]);
        }
        i = next_i;
        j = next_j;
    }
    /* The indexes are not needed any more, so the deletions can be taken out. */
    size_t kept = 0;
    for (size_t k = 0; k < c->findings.count; k++) {
        if (c->findings.items[k].path != NULL) {
            c->findings.items[kept++] = c->findings.items[k];
        }
    }
    c->findings.count = kept;
    return status;
}

fim_status fim_compare_finish(fim_comparison *c) {
    fim_status status = FIM_OK;
    while (status == FIM_OK && c->next < c->options.baseline->entry_count) {
        status = report_missing(c, &c->options.baseline->entries[c->next++]);
    }
    if (status == FIM_OK) {
        status = find_similar(c);
    }
    return status == FIM_OK ? infer_renames(c) : status;
}
