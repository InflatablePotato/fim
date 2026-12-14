#include <stdlib.h>
#include <string.h>

#include "baseline/baseline.h"
#include "baseline/json.h"
#include "core/path.h"
#include "crypto/base64.h"

/*
 * Everything here works on untrusted input. Unknown and duplicate fields are errors, because
 * ignoring them could hide a change, and because other programs could read the file differently.
 */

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
    fim_status status = fim_json_members(object, names, N, values, error);
    if (status == FIM_OK) {
        status = fim_json_numbers(values[TYPES], fim_count_type_names, FIM_COUNT_TYPES,
                                  counts->types, error);
    }
    if (status == FIM_OK) {
        status = fim_json_members(values[STATUS], status_names, STATUS_N, by_status, error);
    }
    if (status == FIM_OK && (!fim_json_number(by_status[OK], UINT64_MAX, &counts->ok) ||
                             !fim_json_number(by_status[ERRORS], UINT64_MAX, &counts->errors))) {
        status = fim_json_invalid(error, "a count is missing or not a number");
    }
    return status == FIM_OK ? fim_json_numbers(by_status[SKIPPED], reasons, FIM_SKIP_COUNT,
                                               counts->skipped, error)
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
        return fim_json_invalid(error, "\"counts\" does not match the entries");
    }
    if (!yyjson_is_bool(scan_complete) || yyjson_get_bool(scan_complete) != (actual->errors == 0)) {
        return fim_json_invalid(error, "\"scan_complete\" does not match the entries");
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
static fim_status parse_path(yyjson_val **values, bool windows, fim_entry *entry,
                             fim_baseline_error *error) {
    fim_status status = fim_json_shown_path(values[ENTRY_PATH], values[ENTRY_PATH_B64],
                                            values[ENTRY_PATH_DISPLAY], windows, &entry->path);
    if (status == FIM_OK) {
        status = fim_path_validate(entry->path, strlen(entry->path), windows);
    }
    return status == FIM_OK || status == FIM_ERR_NO_MEMORY
               ? status
               : fim_json_invalid(error, "invalid path");
}

static bool parse_mode(yyjson_val **values, fim_entry *entry) {
    const char *mode = fim_json_text(values[ENTRY_MODE]);
    uint64_t uid;
    uint64_t gid;
    if (mode == NULL || strlen(mode) != 4 || strspn(mode, "01234567") != 4 ||
        !fim_json_number(values[ENTRY_UID], UINT32_MAX, &uid) ||
        !fim_json_number(values[ENTRY_GID], UINT32_MAX, &gid)) {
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
        entry->has_size = fim_json_number(values[ENTRY_SIZE], UINT64_MAX, &entry->size);
        if (!entry->has_size) {
            return fim_json_invalid(error, "invalid \"size\"");
        }
    }
    if (values[ENTRY_MTIME] != NULL && !parse_mtime(values[ENTRY_MTIME], entry)) {
        return fim_json_invalid(error, "invalid \"mtime_ns\"");
    }
    if (values[ENTRY_NLINK] != NULL) {
        entry->has_nlink = fim_json_number(values[ENTRY_NLINK], UINT64_MAX, &entry->nlink);
        if (!entry->has_nlink) {
            return fim_json_invalid(error, "invalid \"nlink\"");
        }
    }
    if ((values[ENTRY_MODE] != NULL || values[ENTRY_UID] != NULL || values[ENTRY_GID] != NULL) &&
        (windows || !parse_mode(values, entry))) {
        return fim_json_invalid(error, "invalid \"mode\", \"uid\" or \"gid\"");
    }
    if (values[ENTRY_WIN_ATTRS] != NULL &&
        (!windows || !parse_win_attrs(values[ENTRY_WIN_ATTRS], entry))) {
        return fim_json_invalid(error, "invalid \"win_attrs\"");
    }
    if (values[ENTRY_OWNER_SID] != NULL) {
        const char *sid = fim_json_text(values[ENTRY_OWNER_SID]);
        if (!windows || sid == NULL || !is_sid(sid)) {
            return fim_json_invalid(error, "invalid \"owner_sid\"");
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
    const char *type = fim_json_text(values[ENTRY_TYPE]);
    if (type == NULL || !fim_type_from_name(type, &entry->type)) {
        return fim_json_invalid(error, "unknown or missing \"type\"");
    }
    const char *name = fim_json_text(values[ENTRY_STATUS]);
    const char *failure = fim_json_text(values[ENTRY_ERROR]);
    const char *reason = fim_json_text(values[ENTRY_REASON]);
    if (name == NULL) {
        return fim_json_invalid(error, "unknown or missing \"status\"");
    }
    if (strcmp(name, "ok") == 0) {
        entry->status = FIM_ENTRY_OK;
        if (values[ENTRY_ERROR] != NULL || values[ENTRY_REASON] != NULL) {
            return fim_json_invalid(error, "an entry with status \"ok\" has an error or a reason");
        }
        if (entry->type == FIM_TYPE_UNKNOWN) {
            return fim_json_invalid(error, "only an error can have the type \"unknown\"");
        }
        return FIM_OK;
    }
    if (strcmp(name, "error") == 0) {
        entry->status = FIM_ENTRY_ERROR;
        if (failure == NULL || !fim_error_from_name(failure, &entry->error)) {
            return fim_json_invalid(error, "unknown or missing \"error\"");
        }
        if (values[ENTRY_REASON] != NULL || has_any(values, ENTRY_XATTR, ENTRY_STREAMS)) {
            return fim_json_invalid(error, "an error has fields that it cannot have");
        }
        if (entry->type == FIM_TYPE_UNKNOWN && has_any(values, ENTRY_SIZE, ENTRY_WIN_ATTRS)) {
            return fim_json_invalid(error, "an entry of type \"unknown\" has metadata");
        }
        return FIM_OK;
    }
    if (strcmp(name, "skipped") == 0) {
        entry->status = FIM_ENTRY_SKIPPED;
        if (reason == NULL || !fim_skip_reason_from_name(reason, &entry->reason)) {
            return fim_json_invalid(error, "unknown or missing \"reason\"");
        }
        if (values[ENTRY_HASH] != NULL) {
            return fim_json_invalid(error, "a skipped entry has a hash");
        }
        if (entry->type != FIM_TYPE_REGULAR || values[ENTRY_ERROR] != NULL ||
            values[ENTRY_STREAMS] != NULL || has_any(values, ENTRY_MODE, ENTRY_LINK_TARGET_B64)) {
            return fim_json_invalid(error, "a skipped entry has fields that it cannot have");
        }
        return FIM_OK;
    }
    return fim_json_invalid(error, "unknown or missing \"status\"");
}

static fim_status parse_link_target(yyjson_val **values, bool windows, fim_entry *entry,
                                    fim_baseline_error *error) {
    if (values[ENTRY_LINK_TARGET] == NULL && values[ENTRY_LINK_TARGET_B64] == NULL) {
        return FIM_OK;
    }
    fim_status status = fim_json_path(values[ENTRY_LINK_TARGET], values[ENTRY_LINK_TARGET_B64],
                                      windows, &entry->link_target);
    return status == FIM_ERR_INVALID_PATH ? fim_json_invalid(error, "invalid link target") : status;
}

static fim_status parse_hash(yyjson_val *value, fim_algorithm algorithm, fim_entry *entry,
                             fim_baseline_error *error) {
    bool needs_hash = entry->status == FIM_ENTRY_OK && entry->type == FIM_TYPE_REGULAR;
    if (value == NULL) {
        return needs_hash ? fim_json_invalid(error, "a file has no hash") : FIM_OK;
    }
    const char *hash = fim_json_text(value);
    if (!needs_hash || hash == NULL || !fim_digest_text_is_valid(algorithm, hash)) {
        return fim_json_invalid(error, "invalid hash, or one that does not belong here");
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
    return status == FIM_ERR_USAGE ? fim_json_invalid(error, "invalid value in \"xattr\"") : status;
}

/* An empty object means that the attributes were looked for and none is set. */
static fim_status parse_xattr(yyjson_val *object, const fim_baseline_options *options,
                              fim_entry *entry, fim_baseline_error *error) {
    if (object == NULL) {
        return FIM_OK;
    }
    if (!yyjson_is_obj(object)) {
        return fim_json_invalid(error, "\"xattr\" must be an object");
    }
    if (options->xattr_name_count == 0) {
        return fim_json_invalid(error, "\"xattr\" without \"xattr_names\"");
    }
    entry->has_xattrs = true;
    size_t count = yyjson_obj_size(object);
    if (count == 0) {
        return FIM_OK;
    }
    if (count > options->xattr_name_count) {
        return fim_json_invalid(error, "\"xattr\" does not match \"xattr_names\"");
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
            return fim_json_invalid(error, "\"xattr\" does not match \"xattr_names\"");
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
    fim_status status = fim_json_members(object, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    uint64_t size;
    const char *hash = fim_json_text(values[HASH]);
    if (!fim_json_number(values[SIZE], UINT64_MAX, &size) || hash == NULL ||
        !fim_digest_text_is_valid(algorithm, hash)) {
        return fim_json_invalid(error, "invalid or missing \"size\" or \"hash\" of a stream");
    }
    char *name = NULL;
    status = fim_json_path(values[NAME], values[NAME_B64], true, &name);
    if (status == FIM_OK) {
        status = check_stream_name(name);
    }
    if (status == FIM_OK && *previous != NULL && strcmp(*previous, name) >= 0) {
        status = fim_json_invalid(error, "duplicate stream, or streams out of order");
    } else if (status != FIM_OK && status != FIM_ERR_NO_MEMORY) {
        status = fim_json_invalid(error, "invalid or missing \"name\" of a stream");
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
        return fim_json_invalid(error, "invalid \"streams\", or one that does not belong here");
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
    fim_status status = fim_json_members(object, entry_names, ENTRY_FIELDS, values, error);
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
        return fim_json_invalid(error, "the path is deeper than \"max_depth\"");
    }
    size_t count = baseline->entry_count;
    if (count > 0 && strcmp(baseline->entries[count - 1].path, entry->path) >= 0) {
        return fim_json_invalid(error, "duplicate path, or entries out of order");
    }
    return FIM_OK;
}

static fim_status parse_entries(yyjson_val *list, fim_baseline *baseline,
                                fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return fim_json_invalid(error, "\"files\" must be a list");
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
    const char *fim_version = fim_json_text(values[HEADER_FIM_VERSION]);
    const char *host = fim_json_text(values[HEADER_HOST]);
    if (fim_version == NULL || host == NULL) {
        return fim_json_invalid(error, "invalid or missing \"fim_version\" or \"host\"");
    }
    fim_status status = fim_copy_text(fim_version, &baseline->fim_version);
    if (status == FIM_OK) {
        status = fim_copy_text(host, &baseline->host);
    }
    if (status != FIM_OK) {
        return status;
    }
    return fim_json_identity(&(fim_json_identity_values){.id = values[HEADER_ID],
                                                         .created = values[HEADER_CREATED],
                                                         .platform = values[HEADER_PLATFORM],
                                                         .root = values[HEADER_ROOT],
                                                         .algorithm = values[HEADER_ALGORITHM],
                                                         .options = values[HEADER_OPTIONS]},
                             baseline, error);
}

static fim_status parse_document(yyjson_val *root, fim_baseline *baseline,
                                 fim_baseline_error *error) {
    /* These come first, so that a later version is recognised whatever fields it has. */
    if (!yyjson_equals_str(yyjson_obj_get(root, "format"), "fim-baseline")) {
        return fim_json_invalid(error, "not a FIM baseline");
    }
    uint64_t version;
    if (!fim_json_number(yyjson_obj_get(root, "version"), UINT64_MAX, &version) || version != 1) {
        return fim_json_invalid(error, "unsupported format version");
    }

    yyjson_val *values[HEADER_FIELDS];
    fim_baseline_counts claimed = {0};
    fim_status status = fim_json_members(root, header_names, HEADER_FIELDS, values, error);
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
    yyjson_doc *doc;
    fim_status status = fim_json_read(data, size, &doc, error);
    if (status != FIM_OK) {
        return status;
    }
    status = parse_document(yyjson_doc_get_root(doc), baseline, error);
    yyjson_doc_free(doc);
    if (status != FIM_OK) {
        fim_baseline_free(baseline);
    }
    return status;
}
