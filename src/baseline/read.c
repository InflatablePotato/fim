#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <yyjson.h>

#include "baseline/baseline.h"
#include "core/clock.h"
#include "core/exclude.h"
#include "core/path.h"
#include "crypto/base64.h"

/*
 * Everything here works on untrusted input. Unknown and duplicate fields are errors, because
 * ignoring them could hide a change, and because other programs could read the file differently.
 */

static fim_status invalid(fim_baseline_error *error, const char *message) {
    error->message = message;
    return FIM_ERR_BASELINE;
}

/*
 * Sorts the members of an object into values, in the order of names. A missing member gives NULL.
 */
static fim_status get_members(yyjson_val *object, const char *const *names, size_t count,
                              yyjson_val **values, fim_baseline_error *error) {
    if (!yyjson_is_obj(object)) {
        return invalid(error, "a value that must be an object is missing or something else");
    }
    for (size_t i = 0; i < count; i++) {
        values[i] = NULL;
    }
    yyjson_obj_iter iterator = yyjson_obj_iter_with(object);
    for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != NULL;
         key = yyjson_obj_iter_next(&iterator)) {
        size_t i = 0;
        while (i < count && !yyjson_equals_str(key, names[i])) {
            i++;
        }
        if (i == count) {
            return invalid(error, "unknown field");
        }
        if (values[i] != NULL) {
            return invalid(error, "duplicate field");
        }
        values[i] = yyjson_obj_iter_get_val(key);
    }
    return FIM_OK;
}

/* Returns the string, or NULL if the value is missing, not a string, empty or contains a NUL. */
static const char *get_text(yyjson_val *value) {
    const char *text = yyjson_get_str(value);
    return text != NULL && text[0] != '\0' && strlen(text) == yyjson_get_len(value) ? text : NULL;
}

/* Gets an integer from 0 to max. */
static bool get_number(yyjson_val *value, uint64_t max, uint64_t *number) {
    *number = yyjson_get_uint(value);
    return yyjson_is_uint(value) && *number <= max;
}

static bool is_uuid(const char *text) {
    static const char form[] = "00000000-0000-0000-0000-000000000000";
    if (strlen(text) != sizeof form - 1) {
        return false;
    }
    for (size_t i = 0; i < sizeof form - 1; i++) {
        bool is_hex = (text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f');
        if (form[i] == '-' ? text[i] != '-' : !is_hex) {
            return false;
        }
    }
    return true;
}

static bool is_letter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool is_absolute(const char *root, fim_platform platform) {
    if (platform != FIM_PLATFORM_WINDOWS) {
        return root[0] == '/';
    }
    return (is_letter(root[0]) && root[1] == ':' && root[2] == '\\') ||
           (root[0] == '\\' && root[1] == '\\');
}

static fim_status parse_exclude(yyjson_val *list, fim_baseline_options *options,
                                fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return invalid(error, "\"exclude\" must be a list");
    }
    size_t count = yyjson_arr_size(list);
    if (count == 0) {
        return FIM_OK;
    }
    options->exclude = calloc(count, sizeof *options->exclude);
    if (options->exclude == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        const char *pattern = get_text(item);
        fim_status status = pattern == NULL ? FIM_ERR_USAGE : fim_exclude_check(pattern);
        if (status == FIM_OK) {
            status = fim_copy_text(pattern, &options->exclude[options->exclude_count]);
        }
        if (status != FIM_OK) {
            return status == FIM_ERR_NO_MEMORY ? status
                                               : invalid(error, "invalid exclusion pattern");
        }
        options->exclude_count++;
    }
    return FIM_OK;
}

static fim_status parse_exclude_files(yyjson_val *list, bool windows, fim_baseline_options *options,
                                      fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return invalid(error, "\"exclude_files\" must be a list");
    }
    size_t count = yyjson_arr_size(list);
    if (count == 0) {
        return FIM_OK;
    }
    options->exclude_files = calloc(count, sizeof *options->exclude_files);
    if (options->exclude_files == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        const char *path = get_text(item);
        if (path == NULL || fim_path_validate(path, strlen(path), windows) != FIM_OK) {
            return invalid(error, "invalid path in \"exclude_files\"");
        }
        fim_status status =
            fim_copy_text(path, &options->exclude_files[options->exclude_file_count]);
        if (status != FIM_OK) {
            return status;
        }
        options->exclude_file_count++;
    }
    return FIM_OK;
}

/* Names are in strictly ascending order, so that two lists can be compared easily. */
static fim_status parse_xattr_names(yyjson_val *list, fim_baseline_options *options,
                                    fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return invalid(error, "\"xattr_names\" must be a list");
    }
    size_t count = yyjson_arr_size(list);
    if (count == 0) {
        return FIM_OK;
    }
    options->xattr_names = calloc(count, sizeof *options->xattr_names);
    if (options->xattr_names == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        const char *name = get_text(item);
        size_t done = options->xattr_name_count;
        if (name == NULL || strlen(name) > FIM_XATTR_NAME_MAX ||
            (done > 0 && strcmp(options->xattr_names[done - 1], name) >= 0)) {
            return invalid(error, "invalid name in \"xattr_names\", or names out of order");
        }
        fim_status status = fim_copy_text(name, &options->xattr_names[done]);
        if (status != FIM_OK) {
            return status;
        }
        options->xattr_name_count++;
    }
    return FIM_OK;
}

static fim_status parse_options(yyjson_val *object, bool windows, fim_baseline_options *options,
                                fim_baseline_error *error) {
    enum {
        EXCLUDE,
        EXCLUDE_FILES,
        EXCLUDE_ICASE,
        FOLLOW_SYMLINKS,
        CROSS_MOUNTS,
        INCLUDE_OFFLINE,
        MAX_DEPTH,
        XATTR_NAMES,
        N
    };
    static const char *const names[N] = {"exclude",         "exclude_files", "exclude_icase",
                                         "follow_symlinks", "cross_mounts",  "include_offline",
                                         "max_depth",       "xattr_names"};
    yyjson_val *values[N];
    fim_status status = get_members(object, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    if (!yyjson_is_bool(values[EXCLUDE_ICASE]) || !yyjson_is_bool(values[FOLLOW_SYMLINKS]) ||
        !yyjson_is_bool(values[CROSS_MOUNTS]) || !yyjson_is_bool(values[INCLUDE_OFFLINE])) {
        return invalid(error, "an option is missing or not true or false");
    }
    options->exclude_icase = yyjson_get_bool(values[EXCLUDE_ICASE]);
    options->follow_symlinks = yyjson_get_bool(values[FOLLOW_SYMLINKS]);
    options->cross_mounts = yyjson_get_bool(values[CROSS_MOUNTS]);
    options->include_offline = yyjson_get_bool(values[INCLUDE_OFFLINE]);
    if (!yyjson_is_null(values[MAX_DEPTH])) {
        uint64_t depth;
        if (!get_number(values[MAX_DEPTH], UINT32_MAX, &depth) || depth == 0) {
            return invalid(error, "invalid \"max_depth\"");
        }
        options->max_depth = (uint32_t)depth;
    }
    status = parse_exclude(values[EXCLUDE], options, error);
    if (status == FIM_OK) {
        status = parse_exclude_files(values[EXCLUDE_FILES], windows, options, error);
    }
    return status == FIM_OK ? parse_xattr_names(values[XATTR_NAMES], options, error) : status;
}

/* Gets one number for each name. All must be there. */
static fim_status parse_numbers(yyjson_val *object, const char *const *names, size_t count,
                                uint64_t *numbers, fim_baseline_error *error) {
    enum { MOST = 8 };
    yyjson_val *values[MOST];
    static_assert((int)FIM_COUNT_TYPES <= MOST && (int)FIM_SKIP_COUNT <= MOST, "too small");
    fim_status status = get_members(object, names, count, values, error);
    for (size_t i = 0; status == FIM_OK && i < count; i++) {
        if (!get_number(values[i], UINT64_MAX, &numbers[i])) {
            status = invalid(error, "a count is missing or not a number");
        }
    }
    return status;
}

/* Reads what the header claims; check_counts compares it with the entries. */
static fim_status parse_counts(yyjson_val *object, fim_baseline_counts *counts,
                               fim_baseline_error *error) {
    enum { TYPES, STATUS, N };
    enum { OK, ERRORS, SKIPPED, STATUS_N };
    static const char *const names[N] = {"types", "status"};
    static const char *const status_names[STATUS_N] = {"ok", "error", "skipped"};
    const char *reasons[FIM_SKIP_COUNT];
    for (int i = 0; i < FIM_SKIP_COUNT; i++) {
        reasons[i] = fim_skip_reason_name((fim_skip_reason)i);
    }
    yyjson_val *values[N];
    yyjson_val *by_status[STATUS_N];
    fim_status status = get_members(object, names, N, values, error);
    if (status == FIM_OK) {
        status = parse_numbers(values[TYPES], fim_count_type_names, FIM_COUNT_TYPES, counts->types,
                               error);
    }
    if (status == FIM_OK) {
        status = get_members(values[STATUS], status_names, STATUS_N, by_status, error);
    }
    if (status == FIM_OK && (!get_number(by_status[OK], UINT64_MAX, &counts->ok) ||
                             !get_number(by_status[ERRORS], UINT64_MAX, &counts->errors))) {
        status = invalid(error, "a count is missing or not a number");
    }
    return status == FIM_OK
               ? parse_numbers(by_status[SKIPPED], reasons, FIM_SKIP_COUNT, counts->skipped, error)
               : status;
}

static fim_status check_counts(const fim_baseline_counts *claimed, const fim_baseline *baseline,
                               yyjson_val *scan_complete, fim_baseline_error *error) {
    const fim_baseline_counts *actual = &baseline->counts;
    bool same = claimed->ok == actual->ok && claimed->errors == actual->errors;
    for (int i = 0; i < FIM_COUNT_TYPES; i++) {
        same = same && claimed->types[i] == actual->types[i];
    }
    for (int i = 0; i < FIM_SKIP_COUNT; i++) {
        same = same && claimed->skipped[i] == actual->skipped[i];
    }
    if (!same) {
        return invalid(error, "\"counts\" does not match the entries");
    }
    if (!yyjson_is_bool(scan_complete) || yyjson_get_bool(scan_complete) != (actual->errors == 0)) {
        return invalid(error, "\"scan_complete\" does not match the entries");
    }
    return FIM_OK;
}

enum {
    ENTRY_PATH,
    ENTRY_PATH_B64,
    ENTRY_PATH_DISPLAY,
    ENTRY_TYPE,
    ENTRY_STATUS,
    ENTRY_ERROR,
    ENTRY_REASON,
    ENTRY_SIZE,
    ENTRY_MTIME,
    ENTRY_MODE,
    ENTRY_UID,
    ENTRY_GID,
    ENTRY_OWNER_SID,
    ENTRY_NLINK,
    ENTRY_WIN_ATTRS, /* the last one that an error can have */
    ENTRY_XATTR,
    ENTRY_LINK_TARGET,
    ENTRY_LINK_TARGET_B64,
    ENTRY_HASH,
    ENTRY_STREAMS,
    ENTRY_FIELDS
};

static const char *const entry_names[ENTRY_FIELDS] = {
    [ENTRY_PATH] = "path",
    [ENTRY_PATH_B64] = "path_b64",
    [ENTRY_PATH_DISPLAY] = "path_display",
    [ENTRY_TYPE] = "type",
    [ENTRY_STATUS] = "status",
    [ENTRY_ERROR] = "error",
    [ENTRY_REASON] = "reason",
    [ENTRY_SIZE] = "size",
    [ENTRY_MTIME] = "mtime_ns",
    [ENTRY_MODE] = "mode",
    [ENTRY_UID] = "uid",
    [ENTRY_GID] = "gid",
    [ENTRY_OWNER_SID] = "owner_sid",
    [ENTRY_NLINK] = "nlink",
    [ENTRY_WIN_ATTRS] = "win_attrs",
    [ENTRY_XATTR] = "xattr",
    [ENTRY_LINK_TARGET] = "link_target",
    [ENTRY_LINK_TARGET_B64] = "link_target_b64",
    [ENTRY_HASH] = "hash",
    [ENTRY_STREAMS] = "streams",
};

/* Reads text that is stored either as it is or as base64. The caller frees *path. */
static fim_status parse_path_text(yyjson_val *plain, yyjson_val *base64, bool utf16, char **path) {
    if ((plain == NULL) == (base64 == NULL)) {
        return FIM_ERR_INVALID_PATH;
    }
    const char *text = get_text(plain != NULL ? plain : base64);
    if (text == NULL) {
        return FIM_ERR_INVALID_PATH;
    }
    return plain != NULL ? fim_copy_text(text, path) : fim_path_decode(text, utf16, path);
}

/* The version for people must say what the real name says. */
static fim_status check_display(const char *path, bool utf16, const char *display) {
    if (display == NULL) {
        return FIM_ERR_INVALID_PATH;
    }
    fim_path_text text;
    fim_status status = fim_path_encode(path, utf16, &text);
    if (status == FIM_OK) {
        status = strcmp(text.path_display, display) == 0 ? FIM_OK : FIM_ERR_INVALID_PATH;
        fim_path_text_free(&text);
    }
    return status;
}

static fim_status parse_path(yyjson_val **values, bool windows, fim_entry *entry,
                             fim_baseline_error *error) {
    fim_status status =
        parse_path_text(values[ENTRY_PATH], values[ENTRY_PATH_B64], windows, &entry->path);
    if (status == FIM_OK) {
        status = fim_path_validate(entry->path, strlen(entry->path), windows);
    }
    if (status == FIM_OK && values[ENTRY_PATH_B64] != NULL) {
        status = check_display(entry->path, windows, get_text(values[ENTRY_PATH_DISPLAY]));
    } else if (status == FIM_OK && values[ENTRY_PATH_DISPLAY] != NULL) {
        status = FIM_ERR_INVALID_PATH;
    }
    return status == FIM_OK || status == FIM_ERR_NO_MEMORY ? status
                                                           : invalid(error, "invalid path");
}

static bool parse_mode(yyjson_val **values, fim_entry *entry) {
    const char *mode = get_text(values[ENTRY_MODE]);
    uint64_t uid;
    uint64_t gid;
    if (mode == NULL || strlen(mode) != 4 || strspn(mode, "01234567") != 4 ||
        !get_number(values[ENTRY_UID], UINT32_MAX, &uid) ||
        !get_number(values[ENTRY_GID], UINT32_MAX, &gid)) {
        return false;
    }
    for (int i = 0; i < 4; i++) {
        entry->mode = entry->mode * 8 + (uint32_t)(mode[i] - '0');
    }
    entry->uid = (uint32_t)uid;
    entry->gid = (uint32_t)gid;
    entry->has_mode = true;
    return true;
}

static bool parse_mtime(yyjson_val *value, fim_entry *entry) {
    if (!yyjson_is_int(value) || (yyjson_is_uint(value) && yyjson_get_uint(value) > INT64_MAX)) {
        return false;
    }
    entry->mtime_ns = yyjson_get_sint(value);
    entry->has_mtime = true;
    return true;
}

/* The names must be in their fixed order, so that a set of attributes has one spelling. */
static bool parse_win_attrs(yyjson_val *list, fim_entry *entry) {
    if (!yyjson_is_arr(list)) {
        return false;
    }
    unsigned next = 0;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        while (next < 3 && !yyjson_equals_str(item, fim_win_attr_names[next])) {
            next++;
        }
        if (next == 3) {
            return false;
        }
        entry->win_attrs |= 1U << next++;
    }
    entry->has_win_attrs = true;
    return true;
}

static bool is_sid(const char *text) {
    size_t length = strlen(text);
    return length <= 184 && strncmp(text, "S-1-", 4) == 0 &&
           strspn(text + 1, "-0123456789") == length - 1;
}

static fim_status parse_metadata(yyjson_val **values, bool windows, fim_entry *entry,
                                 fim_baseline_error *error) {
    if (values[ENTRY_SIZE] != NULL) {
        entry->has_size = get_number(values[ENTRY_SIZE], UINT64_MAX, &entry->size);
        if (!entry->has_size) {
            return invalid(error, "invalid \"size\"");
        }
    }
    if (values[ENTRY_MTIME] != NULL && !parse_mtime(values[ENTRY_MTIME], entry)) {
        return invalid(error, "invalid \"mtime_ns\"");
    }
    if (values[ENTRY_NLINK] != NULL) {
        entry->has_nlink = get_number(values[ENTRY_NLINK], UINT64_MAX, &entry->nlink);
        if (!entry->has_nlink) {
            return invalid(error, "invalid \"nlink\"");
        }
    }
    if ((values[ENTRY_MODE] != NULL || values[ENTRY_UID] != NULL || values[ENTRY_GID] != NULL) &&
        (windows || !parse_mode(values, entry))) {
        return invalid(error, "invalid \"mode\", \"uid\" or \"gid\"");
    }
    if (values[ENTRY_WIN_ATTRS] != NULL &&
        (!windows || !parse_win_attrs(values[ENTRY_WIN_ATTRS], entry))) {
        return invalid(error, "invalid \"win_attrs\"");
    }
    if (values[ENTRY_OWNER_SID] != NULL) {
        const char *sid = get_text(values[ENTRY_OWNER_SID]);
        if (!windows || sid == NULL || !is_sid(sid)) {
            return invalid(error, "invalid \"owner_sid\"");
        }
        return fim_copy_text(sid, &entry->owner_sid);
    }
    return FIM_OK;
}

static bool has_any(yyjson_val **values, int first, int last) {
    for (int i = first; i <= last; i++) {
        if (values[i] != NULL) {
            return true;
        }
    }
    return false;
}

/* Checks which fields each status allows, and reads those that decide it. */
static fim_status parse_status(yyjson_val **values, fim_entry *entry, fim_baseline_error *error) {
    const char *type = get_text(values[ENTRY_TYPE]);
    if (type == NULL || !fim_type_from_name(type, &entry->type)) {
        return invalid(error, "unknown or missing \"type\"");
    }
    const char *name = get_text(values[ENTRY_STATUS]);
    const char *failure = get_text(values[ENTRY_ERROR]);
    const char *reason = get_text(values[ENTRY_REASON]);
    if (name == NULL) {
        return invalid(error, "unknown or missing \"status\"");
    }
    if (strcmp(name, "ok") == 0) {
        entry->status = FIM_ENTRY_OK;
        if (values[ENTRY_ERROR] != NULL || values[ENTRY_REASON] != NULL) {
            return invalid(error, "an entry with status \"ok\" has an error or a reason");
        }
        if (entry->type == FIM_TYPE_UNKNOWN) {
            return invalid(error, "only an error can have the type \"unknown\"");
        }
        return FIM_OK;
    }
    if (strcmp(name, "error") == 0) {
        entry->status = FIM_ENTRY_ERROR;
        if (failure == NULL || !fim_error_from_name(failure, &entry->error)) {
            return invalid(error, "unknown or missing \"error\"");
        }
        if (values[ENTRY_REASON] != NULL || has_any(values, ENTRY_XATTR, ENTRY_STREAMS)) {
            return invalid(error, "an error has fields that it cannot have");
        }
        if (entry->type == FIM_TYPE_UNKNOWN && has_any(values, ENTRY_SIZE, ENTRY_WIN_ATTRS)) {
            return invalid(error, "an entry of type \"unknown\" has metadata");
        }
        return FIM_OK;
    }
    if (strcmp(name, "skipped") == 0) {
        entry->status = FIM_ENTRY_SKIPPED;
        if (reason == NULL || !fim_skip_reason_from_name(reason, &entry->reason)) {
            return invalid(error, "unknown or missing \"reason\"");
        }
        if (values[ENTRY_HASH] != NULL) {
            return invalid(error, "a skipped entry has a hash");
        }
        if (entry->type != FIM_TYPE_REGULAR || values[ENTRY_ERROR] != NULL ||
            values[ENTRY_STREAMS] != NULL || has_any(values, ENTRY_MODE, ENTRY_LINK_TARGET_B64)) {
            return invalid(error, "a skipped entry has fields that it cannot have");
        }
        return FIM_OK;
    }
    return invalid(error, "unknown or missing \"status\"");
}

static fim_status parse_link_target(yyjson_val **values, bool windows, fim_entry *entry,
                                    fim_baseline_error *error) {
    if (values[ENTRY_LINK_TARGET] == NULL && values[ENTRY_LINK_TARGET_B64] == NULL) {
        return FIM_OK;
    }
    fim_status status = parse_path_text(values[ENTRY_LINK_TARGET], values[ENTRY_LINK_TARGET_B64],
                                        windows, &entry->link_target);
    return status == FIM_ERR_INVALID_PATH ? invalid(error, "invalid link target") : status;
}

static fim_status parse_hash(yyjson_val *value, fim_algorithm algorithm, fim_entry *entry,
                             fim_baseline_error *error) {
    bool needs_hash = entry->status == FIM_ENTRY_OK && entry->type == FIM_TYPE_REGULAR;
    if (value == NULL) {
        return needs_hash ? invalid(error, "a file has no hash") : FIM_OK;
    }
    const char *hash = get_text(value);
    if (!needs_hash || hash == NULL || !fim_digest_text_is_valid(algorithm, hash)) {
        return invalid(error, "invalid hash, or one that does not belong here");
    }
    return fim_copy_text(hash, &entry->hash);
}

/* Reads one attribute. Nothing is known about the meaning of the value, so any bytes are valid. */
static fim_status parse_xattr_value(yyjson_val *key, yyjson_val *value, fim_xattr *xattr,
                                    fim_baseline_error *error) {
    const char *text = yyjson_get_str(value); /* empty if the attribute is */
    unsigned char *data = NULL;
    size_t size;
    fim_status status = text == NULL || strlen(text) != yyjson_get_len(value)
                            ? FIM_ERR_USAGE
                            : fim_base64_decode(text, &data, &size);
    free(data); /* only compared, for which the base64 is enough */
    if (status == FIM_OK) {
        status = fim_copy_text(yyjson_get_str(key), &xattr->name);
    }
    if (status == FIM_OK) {
        status = fim_copy_text(text, &xattr->value);
    }
    return status == FIM_ERR_USAGE ? invalid(error, "invalid value in \"xattr\"") : status;
}

/* An empty object means that the attributes were looked for and none is set. */
static fim_status parse_xattr(yyjson_val *object, const fim_baseline_options *options,
                              fim_entry *entry, fim_baseline_error *error) {
    if (object == NULL) {
        return FIM_OK;
    }
    if (!yyjson_is_obj(object)) {
        return invalid(error, "\"xattr\" must be an object");
    }
    if (options->xattr_name_count == 0) {
        return invalid(error, "\"xattr\" without \"xattr_names\"");
    }
    entry->has_xattrs = true;
    size_t count = yyjson_obj_size(object);
    if (count == 0) {
        return FIM_OK;
    }
    if (count > options->xattr_name_count) {
        return invalid(error, "\"xattr\" does not match \"xattr_names\"");
    }
    entry->xattrs = calloc(count, sizeof *entry->xattrs);
    if (entry->xattrs == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    /* Both are in ascending order, so each search goes on after the last name that was found. */
    size_t next = 0;
    yyjson_obj_iter iterator = yyjson_obj_iter_with(object);
    for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != NULL;
         key = yyjson_obj_iter_next(&iterator)) {
        while (next < options->xattr_name_count &&
               !yyjson_equals_str(key, options->xattr_names[next])) {
            next++;
        }
        if (next++ == options->xattr_name_count) {
            return invalid(error, "\"xattr\" does not match \"xattr_names\"");
        }
        fim_status status = parse_xattr_value(key, yyjson_obj_iter_get_val(key),
                                              &entry->xattrs[entry->xattr_count++], error);
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

/* The name without the ":" and ":$DATA" around it. Windows allows 255 UTF-16 units. */
static fim_status check_stream_name(const char *name) {
    if (name[strcspn(name, "/\\:")] != '\0') {
        return FIM_ERR_INVALID_PATH;
    }
    uint16_t *units;
    size_t count;
    fim_status status = fim_path_to_utf16(name, &units, &count);
    if (status == FIM_OK) {
        free(units);
        status = count <= 255 ? FIM_OK : FIM_ERR_INVALID_PATH;
    }
    return status;
}

/* Checks one stream and replaces *previous, the name of the one before it or NULL. */
static fim_status parse_stream(yyjson_val *object, fim_algorithm algorithm, char **previous,
                               fim_baseline_error *error) {
    enum { NAME, NAME_B64, SIZE, HASH, N };
    static const char *const names[N] = {"name", "name_b64", "size", "hash"};
    yyjson_val *values[N];
    fim_status status = get_members(object, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    uint64_t size;
    const char *hash = get_text(values[HASH]);
    if (!get_number(values[SIZE], UINT64_MAX, &size) || hash == NULL ||
        !fim_digest_text_is_valid(algorithm, hash)) {
        return invalid(error, "invalid or missing \"size\" or \"hash\" of a stream");
    }
    char *name = NULL;
    status = parse_path_text(values[NAME], values[NAME_B64], true, &name);
    if (status == FIM_OK) {
        status = check_stream_name(name);
    }
    if (status == FIM_OK && *previous != NULL && strcmp(*previous, name) >= 0) {
        status = invalid(error, "duplicate stream, or streams out of order");
    } else if (status != FIM_OK && status != FIM_ERR_NO_MEMORY) {
        status = invalid(error, "invalid or missing \"name\" of a stream");
    }
    free(*previous);
    *previous = name;
    return status;
}

/* An empty list means that streams were looked for and there are none. */
static fim_status parse_streams(yyjson_val *list, const fim_baseline *baseline, fim_entry *entry,
                                fim_baseline_error *error) {
    if (list == NULL) {
        return FIM_OK;
    }
    if (baseline->platform != FIM_PLATFORM_WINDOWS || !yyjson_is_arr(list) ||
        (entry->type != FIM_TYPE_REGULAR && entry->type != FIM_TYPE_DIRECTORY)) {
        return invalid(error, "invalid \"streams\", or one that does not belong here");
    }
    char *previous = NULL;
    fim_status status = FIM_OK;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); status == FIM_OK && item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        status = parse_stream(item, baseline->algorithm, &previous, error);
    }
    free(previous);
    entry->has_streams = true;
    return status;
}

static bool is_too_deep(const char *path, uint32_t max_depth) {
    uint32_t depth = 1;
    for (; max_depth != 0 && *path != '\0'; path++) {
        if (*path == '/' && ++depth > max_depth) {
            return true;
        }
    }
    return false;
}

static fim_status parse_entry(yyjson_val *object, const fim_baseline *baseline, fim_entry *entry,
                              fim_baseline_error *error) {
    bool windows = baseline->platform == FIM_PLATFORM_WINDOWS;
    yyjson_val *values[ENTRY_FIELDS];
    fim_status status = get_members(object, entry_names, ENTRY_FIELDS, values, error);
    if (status == FIM_OK) {
        status = parse_path(values, windows, entry, error);
    }
    if (status == FIM_OK) {
        status = parse_status(values, entry, error);
    }
    if (status == FIM_OK) {
        status = parse_metadata(values, windows, entry, error);
    }
    if (status == FIM_OK) {
        status = parse_link_target(values, windows, entry, error);
    }
    if (status == FIM_OK) {
        status = parse_hash(values[ENTRY_HASH], baseline->algorithm, entry, error);
    }
    if (status == FIM_OK) {
        status = parse_xattr(values[ENTRY_XATTR], &baseline->options, entry, error);
    }
    if (status == FIM_OK) {
        status = parse_streams(values[ENTRY_STREAMS], baseline, entry, error);
    }
    if (status != FIM_OK) {
        return status;
    }
    if (is_too_deep(entry->path, baseline->options.max_depth)) {
        return invalid(error, "the path is deeper than \"max_depth\"");
    }
    size_t count = baseline->entry_count;
    if (count > 0 && strcmp(baseline->entries[count - 1].path, entry->path) >= 0) {
        return invalid(error, "duplicate path, or entries out of order");
    }
    return FIM_OK;
}

static fim_status parse_entries(yyjson_val *list, fim_baseline *baseline,
                                fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return invalid(error, "\"files\" must be a list");
    }
    yyjson_arr_iter iterator = yyjson_arr_iter_with(list);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != NULL;
         item = yyjson_arr_iter_next(&iterator)) {
        error->entry = baseline->entry_count + 1;
        fim_entry entry = {0};
        fim_status status = parse_entry(item, baseline, &entry, error);
        if (status != FIM_OK) {
            fim_entry_free(&entry);
            return status;
        }
        status = fim_baseline_append(baseline, &entry);
        if (status != FIM_OK) {
            return status;
        }
    }
    error->entry = 0;
    return FIM_OK;
}

enum {
    HEADER_FORMAT,
    HEADER_VERSION,
    HEADER_FIM_VERSION,
    HEADER_ID,
    HEADER_CREATED,
    HEADER_HOST,
    HEADER_PLATFORM,
    HEADER_ROOT,
    HEADER_ALGORITHM,
    HEADER_OPTIONS,
    HEADER_SCAN_COMPLETE,
    HEADER_COUNTS,
    HEADER_FILES,
    HEADER_FIELDS
};

static const char *const header_names[HEADER_FIELDS] = {
    [HEADER_FORMAT] = "format",
    [HEADER_VERSION] = "version",
    [HEADER_FIM_VERSION] = "fim_version",
    [HEADER_ID] = "id",
    [HEADER_CREATED] = "created",
    [HEADER_HOST] = "host",
    [HEADER_PLATFORM] = "platform",
    [HEADER_ROOT] = "root",
    [HEADER_ALGORITHM] = "algorithm",
    [HEADER_OPTIONS] = "options",
    [HEADER_SCAN_COMPLETE] = "scan_complete",
    [HEADER_COUNTS] = "counts",
    [HEADER_FILES] = "files",
};

static fim_status parse_header(yyjson_val **values, fim_baseline *baseline,
                               fim_baseline_error *error) {
    const char *fim_version = get_text(values[HEADER_FIM_VERSION]);
    const char *id = get_text(values[HEADER_ID]);
    const char *created = get_text(values[HEADER_CREATED]);
    const char *host = get_text(values[HEADER_HOST]);
    const char *platform = get_text(values[HEADER_PLATFORM]);
    const char *root = get_text(values[HEADER_ROOT]);
    const char *algorithm = get_text(values[HEADER_ALGORITHM]);
    if (fim_version == NULL || host == NULL) {
        return invalid(error, "invalid or missing \"fim_version\" or \"host\"");
    }
    if (id == NULL || !is_uuid(id)) {
        return invalid(error, "invalid or missing \"id\"");
    }
    if (created == NULL || !fim_time_text_is_valid(created)) {
        return invalid(error, "invalid or missing \"created\"");
    }
    if (platform == NULL || !fim_platform_from_name(platform, &baseline->platform)) {
        return invalid(error, "unknown or missing \"platform\"");
    }
    if (root == NULL || !is_absolute(root, baseline->platform)) {
        return invalid(error, "\"root\" is missing or not an absolute path");
    }
    if (algorithm == NULL || fim_algorithm_from_name(algorithm, &baseline->algorithm) != FIM_OK) {
        return invalid(error, "missing or unsupported \"algorithm\"");
    }
    const struct {
        const char *text;
        char **copy;
    } texts[] = {{fim_version, &baseline->fim_version},
                 {id, &baseline->id},
                 {created, &baseline->created},
                 {host, &baseline->host},
                 {root, &baseline->root}};
    for (size_t i = 0; i < sizeof texts / sizeof texts[0]; i++) {
        if (fim_copy_text(texts[i].text, texts[i].copy) != FIM_OK) {
            return FIM_ERR_NO_MEMORY;
        }
    }
    return parse_options(values[HEADER_OPTIONS], baseline->platform == FIM_PLATFORM_WINDOWS,
                         &baseline->options, error);
}

static fim_status parse_document(yyjson_val *root, fim_baseline *baseline,
                                 fim_baseline_error *error) {
    /* These come first, so that a later version is recognised whatever fields it has. */
    if (!yyjson_equals_str(yyjson_obj_get(root, "format"), "fim-baseline")) {
        return invalid(error, "not a FIM baseline");
    }
    uint64_t version;
    if (!get_number(yyjson_obj_get(root, "version"), UINT64_MAX, &version) || version != 1) {
        return invalid(error, "unsupported format version");
    }

    yyjson_val *values[HEADER_FIELDS];
    fim_baseline_counts claimed = {0};
    fim_status status = get_members(root, header_names, HEADER_FIELDS, values, error);
    if (status == FIM_OK) {
        status = parse_header(values, baseline, error);
    }
    if (status == FIM_OK) {
        status = parse_counts(values[HEADER_COUNTS], &claimed, error);
    }
    if (status == FIM_OK) {
        status = parse_entries(values[HEADER_FILES], baseline, error);
    }
    if (status == FIM_OK) {
        status = check_counts(&claimed, baseline, values[HEADER_SCAN_COMPLETE], error);
    }
    return status;
}

fim_status fim_baseline_parse(const char *data, size_t size, fim_baseline *baseline,
                              fim_baseline_error *error) {
    *baseline = (fim_baseline){0};
    *error = (fim_baseline_error){0};
    if (size == 0) {
        return invalid(error, "the file is empty");
    }
    yyjson_read_err json_error;
    /* Without YYJSON_READ_INSITU the data is copied and not modified. */
    yyjson_doc *doc =
        yyjson_read_opts((char *)(uintptr_t)data, size, YYJSON_READ_NOFLAG, NULL, &json_error);
    if (doc == NULL) {
        return json_error.code == YYJSON_READ_ERROR_MEMORY_ALLOCATION
                   ? FIM_ERR_NO_MEMORY
                   : invalid(error, "not valid JSON, or incomplete");
    }
    fim_status status = parse_document(yyjson_doc_get_root(doc), baseline, error);
    yyjson_doc_free(doc);
    if (status != FIM_OK) {
        fim_baseline_free(baseline);
    }
    return status;
}
