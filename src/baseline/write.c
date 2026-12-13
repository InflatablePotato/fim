#include <stdio.h>
#include <stdlib.h>

#include <yyjson.h>

#include "baseline/baseline.h"
#include "core/path.h"

/*
 * yyjson reports a failed allocation from each call that adds a value. The results are collected in
 * one flag instead of checking each line.
 */
typedef struct {
    yyjson_mut_doc *doc;
    bool failed;
} writer;

static void add(writer *w, bool added) {
    if (!added) {
        w->failed = true;
    }
}

/* For text that is freed before the document is written. */
static void add_copy(writer *w, yyjson_mut_val *object, const char *key, const char *text) {
    add(w, yyjson_mut_obj_add_strcpy(w->doc, object, key, text));
}

/* Writes text as it is if it is valid Unicode, or as base64. display_key may be NULL. */
static fim_status add_path(writer *w, yyjson_mut_val *object, const char *path, bool utf16,
                           const char *key, const char *base64_key, const char *display_key) {
    fim_path_text text;
    fim_status status = fim_path_encode(path, utf16, &text);
    if (status != FIM_OK) {
        return status;
    }
    if (text.path != NULL) {
        add_copy(w, object, key, text.path);
    } else {
        add_copy(w, object, base64_key, text.path_b64);
        if (display_key != NULL) {
            add_copy(w, object, display_key, text.path_display);
        }
    }
    fim_path_text_free(&text);
    return FIM_OK;
}

static void add_metadata(writer *w, yyjson_mut_val *object, const fim_entry *entry) {
    yyjson_mut_doc *doc = w->doc;
    if (entry->has_size) {
        add(w, yyjson_mut_obj_add_uint(doc, object, "size", entry->size));
    }
    if (entry->has_mtime) {
        add(w, yyjson_mut_obj_add_sint(doc, object, "mtime_ns", entry->mtime_ns));
    }
    if (entry->has_mode) {
        char mode[16];
        (void)snprintf(mode, sizeof mode, "%04o", (unsigned)entry->mode);
        add_copy(w, object, "mode", mode);
        add(w, yyjson_mut_obj_add_uint(doc, object, "uid", entry->uid));
        add(w, yyjson_mut_obj_add_uint(doc, object, "gid", entry->gid));
    }
    if (entry->owner_sid != NULL) {
        add(w, yyjson_mut_obj_add_str(doc, object, "owner_sid", entry->owner_sid));
    }
    if (entry->has_nlink) {
        add(w, yyjson_mut_obj_add_uint(doc, object, "nlink", entry->nlink));
    }
    if (entry->has_win_attrs) {
        yyjson_mut_val *list = yyjson_mut_obj_add_arr(doc, object, "win_attrs");
        for (unsigned i = 0; i < 3; i++) {
            if ((entry->win_attrs & (1U << i)) != 0) {
                add(w, yyjson_mut_arr_add_str(doc, list, fim_win_attr_names[i]));
            }
        }
        add(w, list != NULL);
    }
    if (entry->has_xattrs) {
        yyjson_mut_val *xattrs = yyjson_mut_obj_add_obj(doc, object, "xattr");
        for (size_t i = 0; i < entry->xattr_count; i++) {
            const fim_xattr *xattr = &entry->xattrs[i];
            add(w, yyjson_mut_obj_add_str(doc, xattrs, xattr->name, xattr->value));
        }
        add(w, xattrs != NULL);
    }
}

static fim_status add_entry(writer *w, yyjson_mut_val *files, const fim_entry *entry, bool utf16) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, files);
    fim_status status = add_path(w, object, entry->path, utf16, "path", "path_b64", "path_display");
    if (status != FIM_OK) {
        return status;
    }
    add(w, yyjson_mut_obj_add_str(doc, object, "type", fim_type_name(entry->type)));
    switch (entry->status) {
    case FIM_ENTRY_OK:
        add(w, yyjson_mut_obj_add_str(doc, object, "status", "ok"));
        break;
    case FIM_ENTRY_ERROR:
        add(w, yyjson_mut_obj_add_str(doc, object, "status", "error"));
        add(w, yyjson_mut_obj_add_str(doc, object, "error", fim_error_name(entry->error)));
        break;
    case FIM_ENTRY_SKIPPED:
        add(w, yyjson_mut_obj_add_str(doc, object, "status", "skipped"));
        add(w, yyjson_mut_obj_add_str(doc, object, "reason", fim_skip_reason_name(entry->reason)));
        break;
    }
    add_metadata(w, object, entry);
    if (entry->link_target != NULL) {
        status =
            add_path(w, object, entry->link_target, utf16, "link_target", "link_target_b64", NULL);
    }
    if (entry->hash != NULL) {
        add(w, yyjson_mut_obj_add_str(doc, object, "hash", entry->hash));
    }
    return status;
}

static void add_texts(writer *w, yyjson_mut_val *object, const char *key, char *const *texts,
                      size_t count) {
    yyjson_mut_val *list = yyjson_mut_obj_add_arr(w->doc, object, key);
    for (size_t i = 0; i < count; i++) {
        add(w, yyjson_mut_arr_add_str(w->doc, list, texts[i]));
    }
    add(w, list != NULL);
}

static void add_options(writer *w, yyjson_mut_val *root, const fim_baseline_options *options) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, "options");
    add_texts(w, object, "exclude", options->exclude, options->exclude_count);
    add_texts(w, object, "exclude_files", options->exclude_files, options->exclude_file_count);
    add(w, yyjson_mut_obj_add_bool(doc, object, "exclude_icase", options->exclude_icase));
    add(w, yyjson_mut_obj_add_bool(doc, object, "follow_symlinks", options->follow_symlinks));
    add(w, yyjson_mut_obj_add_bool(doc, object, "cross_mounts", options->cross_mounts));
    add(w, yyjson_mut_obj_add_bool(doc, object, "include_offline", options->include_offline));
    add(w, options->max_depth == 0
               ? yyjson_mut_obj_add_null(doc, object, "max_depth")
               : yyjson_mut_obj_add_uint(doc, object, "max_depth", options->max_depth));
    add_texts(w, object, "xattr_names", options->xattr_names, options->xattr_name_count);
}

static void add_counts(writer *w, yyjson_mut_val *root, const fim_baseline_counts *counts) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, "counts");
    yyjson_mut_val *types = yyjson_mut_obj_add_obj(doc, object, "types");
    for (int i = 0; i < FIM_COUNT_TYPES; i++) {
        add(w, yyjson_mut_obj_add_uint(doc, types, fim_count_type_names[i], counts->types[i]));
    }
    yyjson_mut_val *status = yyjson_mut_obj_add_obj(doc, object, "status");
    add(w, yyjson_mut_obj_add_uint(doc, status, "ok", counts->ok));
    add(w, yyjson_mut_obj_add_uint(doc, status, "error", counts->errors));
    yyjson_mut_val *skipped = yyjson_mut_obj_add_obj(doc, status, "skipped");
    for (int i = 0; i < FIM_SKIP_COUNT; i++) {
        add(w, yyjson_mut_obj_add_uint(doc, skipped, fim_skip_reason_name((fim_skip_reason)i),
                                       counts->skipped[i]));
    }
}

static fim_status build(writer *w, const fim_baseline *baseline) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    add(w, yyjson_mut_obj_add_str(doc, root, "format", "fim-baseline"));
    add(w, yyjson_mut_obj_add_uint(doc, root, "version", 1));
    add(w, yyjson_mut_obj_add_str(doc, root, "fim_version", baseline->fim_version));
    add(w, yyjson_mut_obj_add_str(doc, root, "id", baseline->id));
    add(w, yyjson_mut_obj_add_str(doc, root, "created", baseline->created));
    add(w, yyjson_mut_obj_add_str(doc, root, "host", baseline->host));
    add(w, yyjson_mut_obj_add_str(doc, root, "platform", fim_platform_name(baseline->platform)));
    add(w, yyjson_mut_obj_add_str(doc, root, "root", baseline->root));
    add(w, yyjson_mut_obj_add_str(doc, root, "algorithm", fim_algorithm_name(baseline->algorithm)));
    add_options(w, root, &baseline->options);
    add(w, yyjson_mut_obj_add_bool(doc, root, "scan_complete", baseline->counts.errors == 0));
    add_counts(w, root, &baseline->counts);

    yyjson_mut_val *files = yyjson_mut_obj_add_arr(doc, root, "files");
    bool utf16 = baseline->platform == FIM_PLATFORM_WINDOWS;
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && !w->failed && i < baseline->entry_count; i++) {
        status = add_entry(w, files, &baseline->entries[i], utf16);
    }
    add(w, files != NULL);
    return status;
}

fim_status fim_baseline_write(const fim_baseline *baseline, char **text, size_t *size) {
    *text = NULL;
    *size = 0;
    writer w = {.doc = yyjson_mut_doc_new(NULL)};
    if (w.doc == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    fim_status status = build(&w, baseline);
    if (status == FIM_OK && w.failed) {
        status = FIM_ERR_NO_MEMORY;
    }
    if (status == FIM_OK) {
        yyjson_write_err error;
        *text = yyjson_mut_write_opts(w.doc,
                                      YYJSON_WRITE_PRETTY_TWO_SPACES | YYJSON_WRITE_NEWLINE_AT_END,
                                      NULL, size, &error);
        if (*text == NULL) {
            /* The caller provides valid Unicode, so any other error is FIM's own. */
            status = error.code == YYJSON_WRITE_ERROR_INVALID_STRING ? FIM_ERR_NAME_ENCODING
                                                                     : FIM_ERR_NO_MEMORY;
        }
    }
    yyjson_mut_doc_free(w.doc);
    return status;
}
