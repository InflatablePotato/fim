#include "baseline/compare.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    fim_exclude *exclude;
    uint64_t hits;
} scan_pattern;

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
};

/* Whether a result means that the scan is not a full check. */
typedef enum { CHECKED, NOT_CHECKED } coverage;

static fim_status report(fim_comparison *c, fim_result result, coverage covered, const char *path,
                         const char *detail) {
    c->totals.results[result]++;
    switch (result) {
    case FIM_RESULT_MODIFIED:
    case FIM_RESULT_METADATA:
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
    return result == FIM_RESULT_OK ? FIM_OK
                                   : c->options.handler(c->options.context, result, path, detail);
}

static bool same_xattr_names(const fim_compare_options *options) {
    const fim_baseline_options *old = &options->baseline->options;
    bool same = old->xattr_name_count == options->xattr_name_count;
    for (size_t i = 0; same && i < old->xattr_name_count; i++) {
        same = strcmp(old->xattr_names[i], options->xattr_names[i]) == 0;
    }
    return same;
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
    c->totals.incomplete =
        c->totals.xattr_names_differ || options->baseline->counts.with_streams > 0;
    fim_status status = FIM_OK;
    if (options->pattern_count > 0) {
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
    free(c);
}

const fim_compare_totals *fim_compare_get_totals(const fim_comparison *c) {
    return &c->totals;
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

static bool matches_pattern(const fim_exclude *exclude, char *path, bool is_directory) {
    bool found = fim_exclude_matches(exclude, path, is_directory);
    for (char *slash = strchr(path, '/'); !found && slash != NULL; slash = strchr(slash + 1, '/')) {
        *slash = '\0';
        found = fim_exclude_matches(exclude, path, true);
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
        if (matches_pattern(c->patterns[i].exclude, path, is_directory)) {
            c->patterns[i].hits++;
            any = true;
        }
    }
    return any;
}

static const char excluded_by_scan[] = "excluded by this scan";

/* For an entry that was an error. Its content was never known, so the scan is not a full check. */
static fim_status report_recorded_error(fim_comparison *c, const fim_entry *old,
                                        fim_result result) {
    char detail[128];
    (void)snprintf(detail, sizeof detail, "error in the baseline: %s",
                   fim_status_message(old->error));
    return report(c, result, NOT_CHECKED, old->path, detail);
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
        return report(c, FIM_RESULT_SKIPPED, NOT_CHECKED, old->path, excluded_by_scan);
    }
    if (unseen) {
        return report(c, FIM_RESULT_ERROR, NOT_CHECKED, old->path,
                      "inside a directory that was not checked");
    }
    if (old->status == FIM_ENTRY_ERROR) {
        return report_recorded_error(c, old, FIM_RESULT_DELETED);
    }
    return report(c, FIM_RESULT_DELETED, CHECKED, old->path, NULL);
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

fim_status fim_compare_finish(fim_comparison *c) {
    fim_status status = FIM_OK;
    while (status == FIM_OK && c->next < c->options.baseline->entry_count) {
        status = report_missing(c, &c->options.baseline->entries[c->next++]);
    }
    return status;
}

static fim_status report_type_change(fim_comparison *c, const fim_entry *old, fim_file_type type,
                                     coverage covered) {
    char detail[64];
    (void)snprintf(detail, sizeof detail, "type: %s -> %s", fim_type_name(old->type),
                   fim_type_name(type));
    return report(c, FIM_RESULT_MODIFIED, covered, old->path, detail);
}

static bool same_text(const char *a, const char *b) {
    return a == NULL || b == NULL ? a == b : strcmp(a, b) == 0;
}

typedef struct {
    char text[512]; /* longer than all names together */
    size_t length;
} field_list;

static void add_field(field_list *list, bool differs, const char *name) {
    if (!differs) {
        return;
    }
    int added = snprintf(list->text + list->length, sizeof list->text - list->length, "%s%s",
                         list->length == 0 ? "" : ", ", name);
    if (added > 0) {
        list->length += (size_t)added;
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
 * field can also be missing because it could not be read, and the size matters, because there is no
 * hash to compare.
 */
static void compare_metadata(const fim_comparison *c, const fim_entry *old, const fim_entry *now,
                             field_list *list) {
    bool same_platform = c->options.baseline->platform == c->options.platform;
    bool with_error = old->status != FIM_ENTRY_OK || now->status != FIM_ENTRY_OK;
    bool need_both = same_platform && !with_error;
    if (old->type != FIM_TYPE_DIRECTORY) { /* adding a file to a directory changes these */
        add_field(list, with_error && old->has_size && now->has_size && old->size != now->size,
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

/* Both descriptions are complete. */
static fim_status compare_entries(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    if (old->type != now->type) {
        return report_type_change(c, old, now->type, CHECKED);
    }
    if (old->type == FIM_TYPE_REGULAR && !same_text(old->hash, now->hash)) {
        return report(c, FIM_RESULT_MODIFIED, CHECKED, old->path, NULL);
    }
    if (old->type == FIM_TYPE_SYMLINK && !same_text(old->link_target, now->link_target)) {
        return report(c, FIM_RESULT_MODIFIED, CHECKED, old->path, "link_target");
    }
    field_list list = {.length = 0};
    compare_metadata(c, old, now, &list);
    return list.length == 0 ? report(c, FIM_RESULT_OK, CHECKED, old->path, NULL)
                            : report(c, FIM_RESULT_METADATA, CHECKED, old->path, list.text);
}

static fim_status report_unreadable(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    char detail[128];
    (void)snprintf(detail, sizeof detail, "%s%s", old == NULL ? "not in the baseline; " : "",
                   fim_status_message(now->error));
    fim_result result = fim_status_is_change(now->error) ? FIM_RESULT_CHANGING : FIM_RESULT_ERROR;
    return report(c, result, NOT_CHECKED, now->path, detail);
}

static fim_status report_skipped(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    bool by_design = old->status == FIM_ENTRY_SKIPPED; /* there is nothing to compare with */
    fim_status reason = now->reason == FIM_SKIP_PLACEHOLDER ? FIM_ERR_OFFLINE : FIM_ERR_PSEUDO_FS;
    return report(c, FIM_RESULT_SKIPPED, by_design ? CHECKED : NOT_CHECKED, old->path,
                  fim_status_message(reason));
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
    field_list list = {.length = 0};
    if (now->status != FIM_ENTRY_SKIPPED) {
        compare_metadata(c, old, now, &list);
    }
    char detail[640];
    if (readable) {
        (void)snprintf(detail, sizeof detail, "no baseline digest%s%s",
                       list.length == 0 ? "" : "; changed: ", list.length == 0 ? "" : list.text);
        return report(c, FIM_RESULT_NEW, CHECKED, old->path, detail);
    }
    if (list.length == 0) {
        return report_recorded_error(c, old, FIM_RESULT_SKIPPED);
    }
    (void)snprintf(detail, sizeof detail, "%s; error in the baseline: %s", list.text,
                   fim_status_message(old->error));
    return report(c, FIM_RESULT_METADATA, NOT_CHECKED, old->path, detail);
}

/* Classifies an object that is not excluded. old is NULL if it is not in the baseline. */
static fim_status classify(fim_comparison *c, const fim_entry *old, const fim_entry *now) {
    if (old != NULL && old->status == FIM_ENTRY_ERROR) {
        return classify_error(c, old, now);
    }
    if (now->status == FIM_ENTRY_ERROR) {
        return report_unreadable(c, old, now);
    }
    if (old == NULL) {
        return report(c, FIM_RESULT_NEW, CHECKED, now->path, NULL);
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
    return report(c, FIM_RESULT_NEW, CHECKED, now->path, "no baseline digest");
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
    return report(c, FIM_RESULT_ERROR, NOT_CHECKED, old->path,
                  "matches an exclusion of the baseline");
}

static fim_status next_excluded_by_scan(fim_comparison *c, const fim_compare_object *object) {
    char *path;
    fim_status status = fim_copy_text(object->path, &path);
    if (status != FIM_OK) {
        return status;
    }
    (void)count_pattern_hits(c, path, object->type == FIM_TYPE_DIRECTORY);
    free(path);
    return report(c, FIM_RESULT_SKIPPED, NOT_CHECKED, object->path, excluded_by_scan);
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

    /* Also reads a file without a baseline digest, to find out whether it can be read now. */
    bool read_content = old != NULL && object->type == FIM_TYPE_REGULAR &&
                        (old->status != FIM_ENTRY_OK || old->type == FIM_TYPE_REGULAR);
    fim_entry now;
    status = object->record(object->context, read_content, &now);
    if (status != FIM_OK) {
        return status;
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
