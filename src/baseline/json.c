#include "baseline/json.h"

#include <stdlib.h>
#include <string.h>

#include "core/clock.h"
#include "core/exclude.h"
#include "core/path.h"
#include "version.h"

fim_status fim_json_invalid(fim_baseline_error *error, const char *message) {
    error->message = message;
    return FIM_ERR_BASELINE;
}

/*
 * Sorts the members of an object into values, in the order of names. A missing member gives NULL.
 */
fim_status fim_json_members(yyjson_val *object, const char *const *names, size_t count,
                            yyjson_val **values, fim_baseline_error *error) {
    if (!yyjson_is_obj(object)) {
        return fim_json_invalid(error,
                                "a value that must be an object is missing or something else");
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
            return fim_json_invalid(error, "unknown field");
        }
        if (values[i] != NULL) {
            return fim_json_invalid(error, "duplicate field");
        }
        values[i] = yyjson_obj_iter_get_val(key);
    }
    return FIM_OK;
}

/* Returns the string, or NULL if the value is missing, not a string, empty or contains a NUL. */
const char *fim_json_text(yyjson_val *value) {
    const char *text = yyjson_get_str(value);
    return text != NULL && text[0] != '\0' && strlen(text) == yyjson_get_len(value) ? text : NULL;
}

/* Gets an integer from 0 to max. */
bool fim_json_number(yyjson_val *value, uint64_t max, uint64_t *number) {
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
        return fim_json_invalid(error, "\"exclude\" must be a list");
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
        const char *pattern = fim_json_text(item);
        fim_status status = pattern == NULL ? FIM_ERR_USAGE : fim_exclude_check(pattern);
        if (status == FIM_OK) {
            status = fim_copy_text(pattern, &options->exclude[options->exclude_count]);
        }
        if (status != FIM_OK) {
            return status == FIM_ERR_NO_MEMORY
                       ? status
                       : fim_json_invalid(error, "invalid exclusion pattern");
        }
        options->exclude_count++;
    }
    return FIM_OK;
}

static fim_status parse_exclude_files(yyjson_val *list, bool windows, fim_baseline_options *options,
                                      fim_baseline_error *error) {
    if (!yyjson_is_arr(list)) {
        return fim_json_invalid(error, "\"exclude_files\" must be a list");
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
        const char *path = fim_json_text(item);
        if (path == NULL || fim_path_validate(path, strlen(path), windows) != FIM_OK) {
            return fim_json_invalid(error, "invalid path in \"exclude_files\"");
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
        return fim_json_invalid(error, "\"xattr_names\" must be a list");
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
        const char *name = fim_json_text(item);
        size_t done = options->xattr_name_count;
        if (name == NULL || strlen(name) > FIM_XATTR_NAME_MAX ||
            (done > 0 && strcmp(options->xattr_names[done - 1], name) >= 0)) {
            return fim_json_invalid(error,
                                    "invalid name in \"xattr_names\", or names out of order");
        }
        fim_status status = fim_copy_text(name, &options->xattr_names[done]);
        if (status != FIM_OK) {
            return status;
        }
        options->xattr_name_count++;
    }
    return FIM_OK;
}

fim_status fim_json_options(yyjson_val *object, bool windows, fim_baseline_options *options,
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
    fim_status status = fim_json_members(object, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    if (!yyjson_is_bool(values[EXCLUDE_ICASE]) || !yyjson_is_bool(values[FOLLOW_SYMLINKS]) ||
        !yyjson_is_bool(values[CROSS_MOUNTS]) || !yyjson_is_bool(values[INCLUDE_OFFLINE])) {
        return fim_json_invalid(error, "an option is missing or not true or false");
    }
    options->exclude_icase = yyjson_get_bool(values[EXCLUDE_ICASE]);
    options->follow_symlinks = yyjson_get_bool(values[FOLLOW_SYMLINKS]);
    options->cross_mounts = yyjson_get_bool(values[CROSS_MOUNTS]);
    options->include_offline = yyjson_get_bool(values[INCLUDE_OFFLINE]);
    if (!yyjson_is_null(values[MAX_DEPTH])) {
        uint64_t depth;
        if (!fim_json_number(values[MAX_DEPTH], UINT32_MAX, &depth) || depth == 0) {
            return fim_json_invalid(error, "invalid \"max_depth\"");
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
fim_status fim_json_numbers(yyjson_val *object, const char *const *names, size_t count,
                            uint64_t *numbers, fim_baseline_error *error) {
    enum { MOST = 16 };
    yyjson_val *values[MOST];
    if (count > MOST) {
        return fim_json_invalid(error, "too many counts");
    }
    fim_status status = fim_json_members(object, names, count, values, error);
    for (size_t i = 0; status == FIM_OK && i < count; i++) {
        if (!fim_json_number(values[i], UINT64_MAX, &numbers[i])) {
            status = fim_json_invalid(error, "a count is missing or not a number");
        }
    }
    return status;
}

fim_status fim_json_path(yyjson_val *plain, yyjson_val *base64, bool utf16, char **path) {
    if ((plain == NULL) == (base64 == NULL)) {
        return FIM_ERR_INVALID_PATH;
    }
    const char *text = fim_json_text(plain != NULL ? plain : base64);
    if (text == NULL) {
        return FIM_ERR_INVALID_PATH;
    }
    return plain != NULL ? fim_copy_text(text, path) : fim_path_decode(text, utf16, path);
}

/* Windows allows 255 UTF-16 units, without the ":" and ":$DATA" around them. */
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

fim_status fim_json_stream_name(yyjson_val *plain, yyjson_val *base64, bool utf16, char **name) {
    *name = NULL;
    fim_status status = fim_json_path(plain, base64, utf16, name);
    if (status == FIM_OK) {
        status = check_stream_name(*name);
    }
    if (status != FIM_OK) {
        free(*name);
        *name = NULL;
    }
    return status == FIM_OK || status == FIM_ERR_NO_MEMORY ? status : FIM_ERR_INVALID_PATH;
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

fim_status fim_json_shown_path(yyjson_val *plain, yyjson_val *base64, yyjson_val *display,
                               bool utf16, char **path) {
    *path = NULL;
    fim_status status = fim_json_path(plain, base64, utf16, path);
    if (status == FIM_OK && base64 != NULL) {
        status = check_display(*path, utf16, fim_json_text(display));
    } else if (status == FIM_OK && display != NULL) {
        status = FIM_ERR_INVALID_PATH;
    }
    if (status != FIM_OK) {
        free(*path);
        *path = NULL;
    }
    return status;
}

fim_status fim_json_identity(const fim_json_identity_values *values, fim_baseline *baseline,
                             fim_baseline_error *error) {
    const char *id = fim_json_text(values->id);
    const char *created = fim_json_text(values->created);
    const char *platform = fim_json_text(values->platform);
    const char *root = fim_json_text(values->root);
    const char *algorithm = fim_json_text(values->algorithm);
    if (id == NULL || !is_uuid(id)) {
        return fim_json_invalid(error, "invalid or missing \"id\"");
    }
    if (created == NULL || !fim_time_text_is_valid(created)) {
        return fim_json_invalid(error, "invalid or missing \"created\"");
    }
    if (platform == NULL || !fim_platform_from_name(platform, &baseline->platform)) {
        return fim_json_invalid(error, "unknown or missing \"platform\"");
    }
    if (root == NULL || !is_absolute(root, baseline->platform)) {
        return fim_json_invalid(error, "\"root\" is missing or not an absolute path");
    }
    if (algorithm == NULL || fim_algorithm_from_name(algorithm, &baseline->algorithm) != FIM_OK) {
        return fim_json_invalid(error, "missing or unsupported \"algorithm\"");
    }
    const struct {
        const char *text;
        char **copy;
    } texts[] = {{id, &baseline->id}, {created, &baseline->created}, {root, &baseline->root}};
    for (size_t i = 0; i < sizeof texts / sizeof texts[0]; i++) {
        if (fim_copy_text(texts[i].text, texts[i].copy) != FIM_OK) {
            return FIM_ERR_NO_MEMORY;
        }
    }
    return fim_json_options(values->options, baseline->platform == FIM_PLATFORM_WINDOWS,
                            &baseline->options, error);
}

fim_status fim_json_read(const char *data, size_t size, yyjson_doc **doc,
                         fim_baseline_error *error) {
    *doc = NULL;
    if (size == 0) {
        return fim_json_invalid(error, "the file is empty");
    }
    yyjson_read_err json_error;
    /* Without YYJSON_READ_INSITU the data is copied and not modified. */
    *doc = yyjson_read_opts((char *)(uintptr_t)data, size, YYJSON_READ_NOFLAG, NULL, &json_error);
    if (*doc != NULL) {
        return FIM_OK;
    }
    return json_error.code == YYJSON_READ_ERROR_MEMORY_ALLOCATION
               ? FIM_ERR_NO_MEMORY
               : fim_json_invalid(error, "not valid JSON, or incomplete");
}

void fim_json_check(fim_json_writer *w, bool added) {
    if (!added) {
        w->failed = true;
    }
}

fim_status fim_json_start(fim_json_writer *w, const char *format, yyjson_mut_val **root) {
    *w = (fim_json_writer){.doc = yyjson_mut_doc_new(NULL)};
    if (w->doc == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    *root = yyjson_mut_obj(w->doc);
    yyjson_mut_doc_set_root(w->doc, *root);
    fim_json_check(w, yyjson_mut_obj_add_str(w->doc, *root, "format", format));
    fim_json_check(w, yyjson_mut_obj_add_uint(w->doc, *root, "version", 1));
    fim_json_check(w, yyjson_mut_obj_add_str(w->doc, *root, "fim_version", FIM_VERSION));
    return FIM_OK;
}

/* For text that is freed before the document is written. */
void fim_json_add_copy(fim_json_writer *w, yyjson_mut_val *object, const char *key,
                       const char *text) {
    fim_json_check(w, yyjson_mut_obj_add_strcpy(w->doc, object, key, text));
}

/* Writes text as it is if it is valid Unicode, or as base64. display_key may be NULL. */
fim_status fim_json_add_path(fim_json_writer *w, yyjson_mut_val *object, const char *path,
                             bool utf16, const char *key, const char *base64_key,
                             const char *display_key) {
    fim_path_text text;
    fim_status status = fim_path_encode(path, utf16, &text);
    if (status != FIM_OK) {
        return status;
    }
    if (text.path != NULL) {
        fim_json_add_copy(w, object, key, text.path);
    } else {
        fim_json_add_copy(w, object, base64_key, text.path_b64);
        if (display_key != NULL) {
            fim_json_add_copy(w, object, display_key, text.path_display);
        }
    }
    fim_path_text_free(&text);
    return FIM_OK;
}

void fim_json_add_texts(fim_json_writer *w, yyjson_mut_val *object, const char *key,
                        char *const *texts, size_t count) {
    yyjson_mut_val *list = yyjson_mut_obj_add_arr(w->doc, object, key);
    for (size_t i = 0; i < count; i++) {
        fim_json_check(w, yyjson_mut_arr_add_str(w->doc, list, texts[i]));
    }
    fim_json_check(w, list != NULL);
}

void fim_json_add_options(fim_json_writer *w, yyjson_mut_val *root,
                          const fim_baseline_options *options) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, "options");
    fim_json_add_texts(w, object, "exclude", options->exclude, options->exclude_count);
    fim_json_add_texts(w, object, "exclude_files", options->exclude_files,
                       options->exclude_file_count);
    fim_json_check(w,
                   yyjson_mut_obj_add_bool(doc, object, "exclude_icase", options->exclude_icase));
    fim_json_check(
        w, yyjson_mut_obj_add_bool(doc, object, "follow_symlinks", options->follow_symlinks));
    fim_json_check(w, yyjson_mut_obj_add_bool(doc, object, "cross_mounts", options->cross_mounts));
    fim_json_check(
        w, yyjson_mut_obj_add_bool(doc, object, "include_offline", options->include_offline));
    fim_json_check(w, options->max_depth == 0
                          ? yyjson_mut_obj_add_null(doc, object, "max_depth")
                          : yyjson_mut_obj_add_uint(doc, object, "max_depth", options->max_depth));
    fim_json_add_texts(w, object, "xattr_names", options->xattr_names, options->xattr_name_count);
}

void fim_json_add_counts(fim_json_writer *w, yyjson_mut_val *root,
                         const fim_baseline_counts *counts) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, "counts");
    yyjson_mut_val *types = yyjson_mut_obj_add_obj(doc, object, "types");
    for (int i = 0; i < FIM_COUNT_TYPES; i++) {
        fim_json_check(
            w, yyjson_mut_obj_add_uint(doc, types, fim_count_type_names[i], counts->types[i]));
    }
    yyjson_mut_val *status = yyjson_mut_obj_add_obj(doc, object, "status");
    fim_json_check(w, yyjson_mut_obj_add_uint(doc, status, "ok", counts->ok));
    fim_json_check(w, yyjson_mut_obj_add_uint(doc, status, "error", counts->errors));
    yyjson_mut_val *skipped = yyjson_mut_obj_add_obj(doc, status, "skipped");
    for (int i = 0; i < FIM_SKIP_COUNT; i++) {
        fim_json_check(w, yyjson_mut_obj_add_uint(doc, skipped,
                                                  fim_skip_reason_name((fim_skip_reason)i),
                                                  counts->skipped[i]));
    }
}

fim_status fim_json_finish(fim_json_writer *w, fim_status status, char **text, size_t *size) {
    *text = NULL;
    *size = 0;
    if (status == FIM_OK && w->failed) {
        status = FIM_ERR_NO_MEMORY;
    }
    if (status == FIM_OK) {
        yyjson_write_err error;
        *text = yyjson_mut_write_opts(w->doc,
                                      YYJSON_WRITE_PRETTY_TWO_SPACES | YYJSON_WRITE_NEWLINE_AT_END,
                                      NULL, size, &error);
        if (*text == NULL) {
            /* The caller provides valid Unicode, so any other error is FIM's own. */
            status = error.code == YYJSON_WRITE_ERROR_INVALID_STRING ? FIM_ERR_NAME_ENCODING
                                                                     : FIM_ERR_NO_MEMORY;
        }
    }
    yyjson_mut_doc_free(w->doc);
    w->doc = NULL;
    return status;
}
