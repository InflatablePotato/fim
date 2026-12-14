#include <stdio.h>

#include "baseline/baseline.h"
#include "baseline/json.h"

static void add_metadata(fim_json_writer *w, yyjson_mut_val *object, const fim_entry *entry) {
    yyjson_mut_doc *doc = w->doc;
    if (entry->has_size) {
        fim_json_check(w, yyjson_mut_obj_add_uint(doc, object, "size", entry->size));
    }
    if (entry->has_mtime) {
        fim_json_check(w, yyjson_mut_obj_add_sint(doc, object, "mtime_ns", entry->mtime_ns));
    }
    if (entry->has_mode) {
        char mode[16];
        (void)snprintf(mode, sizeof mode, "%04o", (unsigned)entry->mode);
        fim_json_add_copy(w, object, "mode", mode);
        fim_json_check(w, yyjson_mut_obj_add_uint(doc, object, "uid", entry->uid));
        fim_json_check(w, yyjson_mut_obj_add_uint(doc, object, "gid", entry->gid));
    }
    if (entry->owner_sid != NULL) {
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "owner_sid", entry->owner_sid));
    }
    if (entry->has_nlink) {
        fim_json_check(w, yyjson_mut_obj_add_uint(doc, object, "nlink", entry->nlink));
    }
    if (entry->has_win_attrs) {
        yyjson_mut_val *list = yyjson_mut_obj_add_arr(doc, object, "win_attrs");
        for (unsigned i = 0; i < 3; i++) {
            if ((entry->win_attrs & (1U << i)) != 0) {
                fim_json_check(w, yyjson_mut_arr_add_str(doc, list, fim_win_attr_names[i]));
            }
        }
        fim_json_check(w, list != NULL);
    }
    if (entry->has_xattrs) {
        yyjson_mut_val *xattrs = yyjson_mut_obj_add_obj(doc, object, "xattr");
        for (size_t i = 0; i < entry->xattr_count; i++) {
            const fim_xattr *xattr = &entry->xattrs[i];
            fim_json_check(w, yyjson_mut_obj_add_str(doc, xattrs, xattr->name, xattr->value));
        }
        fim_json_check(w, xattrs != NULL);
    }
}

static fim_status add_entry(fim_json_writer *w, yyjson_mut_val *files, const fim_entry *entry,
                            bool utf16) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, files);
    fim_status status =
        fim_json_add_path(w, object, entry->path, utf16, "path", "path_b64", "path_display");
    if (status != FIM_OK) {
        return status;
    }
    fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "type", fim_type_name(entry->type)));
    switch (entry->status) {
    case FIM_ENTRY_OK:
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "status", "ok"));
        break;
    case FIM_ENTRY_ERROR:
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "status", "error"));
        fim_json_check(w,
                       yyjson_mut_obj_add_str(doc, object, "error", fim_error_name(entry->error)));
        break;
    case FIM_ENTRY_SKIPPED:
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "status", "skipped"));
        fim_json_check(
            w, yyjson_mut_obj_add_str(doc, object, "reason", fim_skip_reason_name(entry->reason)));
        break;
    }
    add_metadata(w, object, entry);
    if (entry->link_target != NULL) {
        status = fim_json_add_path(w, object, entry->link_target, utf16, "link_target",
                                   "link_target_b64", NULL);
    }
    if (entry->hash != NULL) {
        fim_json_check(w, yyjson_mut_obj_add_str(doc, object, "hash", entry->hash));
    }
    return status;
}

static void add_counts(fim_json_writer *w, yyjson_mut_val *root,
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

static fim_status build(fim_json_writer *w, const fim_baseline *baseline) {
    yyjson_mut_doc *doc = w->doc;
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "format", "fim-baseline"));
    fim_json_check(w, yyjson_mut_obj_add_uint(doc, root, "version", 1));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "fim_version", baseline->fim_version));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "id", baseline->id));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "created", baseline->created));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "host", baseline->host));
    fim_json_check(
        w, yyjson_mut_obj_add_str(doc, root, "platform", fim_platform_name(baseline->platform)));
    fim_json_check(w, yyjson_mut_obj_add_str(doc, root, "root", baseline->root));
    fim_json_check(
        w, yyjson_mut_obj_add_str(doc, root, "algorithm", fim_algorithm_name(baseline->algorithm)));
    fim_json_add_options(w, root, &baseline->options);
    fim_json_check(
        w, yyjson_mut_obj_add_bool(doc, root, "scan_complete", baseline->counts.errors == 0));
    add_counts(w, root, &baseline->counts);

    yyjson_mut_val *files = yyjson_mut_obj_add_arr(doc, root, "files");
    bool utf16 = baseline->platform == FIM_PLATFORM_WINDOWS;
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && !w->failed && i < baseline->entry_count; i++) {
        status = add_entry(w, files, &baseline->entries[i], utf16);
    }
    fim_json_check(w, files != NULL);
    return status;
}

fim_status fim_baseline_write(const fim_baseline *baseline, char **text, size_t *size) {
    fim_json_writer w = {.doc = yyjson_mut_doc_new(NULL)};
    fim_status status = w.doc == NULL ? FIM_ERR_NO_MEMORY : build(&w, baseline);
    return fim_json_finish(&w, status, text, size);
}
