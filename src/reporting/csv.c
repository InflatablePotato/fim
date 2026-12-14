/* SPDX-License-Identifier: Apache-2.0 */
#include "reporting/csv.h"

#include <inttypes.h>
#include <string.h>

/*
 * Ends a cell, whose text is complete, with a separator. Control characters have been escaped, so
 * there are no line breaks in it. text may be NULL.
 */
static void add_cell(fim_buffer *b, const char *text, const char *separator) {
    if (text != NULL && text[strcspn(text, ",\" ")] != '\0') {
        fim_buffer_add(b, "\"");
        for (const char *quote; (quote = strchr(text, '"')) != NULL; text = quote + 1) {
            fim_buffer_format(b, "%.*s\"\"", (int)(quote - text), text);
        }
        fim_buffer_add(b, text);
        fim_buffer_add(b, "\"");
    } else if (text != NULL) {
        fim_buffer_add(b, text);
    }
    fim_buffer_add(b, separator);
}

static void end_cell(fim_buffer *b, fim_buffer *cell, const char *separator) {
    if (cell->status != FIM_OK && b->status == FIM_OK) {
        b->status = cell->status;
    }
    add_cell(b, cell->data, separator);
    fim_buffer_free(cell);
}

/*
 * Adds an untrusted name at the end of a cell. A spreadsheet can take a cell that starts with one
 * of these characters as a formula. The escape can be undone like the others.
 */
static void add_name(fim_buffer *cell, const char *name) {
    if (cell->size == 0 && name[0] != '\0' && strchr("=+-@", name[0]) != NULL) {
        fim_buffer_format(cell, "\\x%02X", (unsigned)name[0]);
        name++;
    }
    fim_buffer_add_name(cell, name);
}

/* name may be NULL. */
static void add_name_cell(fim_buffer *b, const char *name, const char *separator) {
    fim_buffer cell = {0};
    if (name != NULL) {
        add_name(&cell, name);
    }
    end_cell(b, &cell, separator);
}

/* Adds the name of a stream to a list. Unlike a ":", it can contain the separator of the list. */
static void add_stream_name(fim_buffer *cell, size_t index, const char *name) {
    fim_buffer escaped = {0};
    fim_buffer_add(cell, index == 0 ? "" : ";");
    if (cell->size == 0) {
        add_name(&escaped, name);
    } else {
        fim_buffer_add_name(&escaped, name);
    }
    const char *rest = escaped.data == NULL ? "" : escaped.data;
    for (const char *end; (end = strchr(rest, ';')) != NULL; rest = end + 1) {
        fim_buffer_format(cell, "%.*s\\x3B", (int)(end - rest), rest);
    }
    fim_buffer_add(cell, rest);
    if (escaped.status != FIM_OK && cell->status == FIM_OK) {
        cell->status = escaped.status;
    }
    fim_buffer_free(&escaped);
}

static void add_number(fim_buffer *b, bool is_set, uint64_t number) {
    if (is_set) {
        fim_buffer_format(b, "%" PRIu64, number);
    }
    fim_buffer_add(b, ",");
}

static const char *status_name(fim_entry_status status) {
    return status == FIM_ENTRY_OK ? "ok" : status == FIM_ENTRY_ERROR ? "error" : "skipped";
}

static void add_metadata(fim_buffer *b, const fim_entry *entry) {
    add_number(b, entry->has_size, entry->size);
    if (entry->has_mtime) {
        fim_buffer_format(b, "%" PRId64, entry->mtime_ns);
    }
    fim_buffer_add(b, ",");
    if (entry->has_mode) {
        fim_buffer_format(b, "%04" PRIo32, entry->mode);
    }
    fim_buffer_add(b, ",");
    add_number(b, entry->has_mode, entry->uid);
    add_number(b, entry->has_mode, entry->gid);
    add_cell(b, entry->owner_sid, ",");
    add_number(b, entry->has_nlink, entry->nlink);
    const char *separator = "";
    for (size_t i = 0; i < sizeof fim_win_attr_names / sizeof fim_win_attr_names[0]; i++) {
        if (entry->has_win_attrs && (entry->win_attrs & (1U << i)) != 0) {
            fim_buffer_format(b, "%s%s", separator, fim_win_attr_names[i]);
            separator = ";";
        }
    }
    fim_buffer_add(b, ",");
    fim_buffer cell = {0};
    for (size_t i = 0; i < entry->xattr_count; i++) {
        fim_buffer_add(&cell, i == 0 ? "" : ";");
        add_name(&cell, entry->xattrs[i].name);
        fim_buffer_format(&cell, "=%s", entry->xattrs[i].value);
    }
    end_cell(b, &cell, ",");
}

void fim_csv_baseline(fim_buffer *b, const fim_baseline *baseline) {
    fim_buffer_add(b, "path,type,status,error,reason,size,mtime_ns,mode,uid,gid,owner_sid,nlink,"
                      "win_attrs,xattr,link_target,hash,streams\n");
    for (size_t i = 0; i < baseline->entry_count; i++) {
        const fim_entry *entry = &baseline->entries[i];
        add_name_cell(b, entry->path, ",");
        add_cell(b, fim_type_name(entry->type), ",");
        add_cell(b, status_name(entry->status), ",");
        add_cell(b, entry->status == FIM_ENTRY_ERROR ? fim_error_name(entry->error) : NULL, ",");
        add_cell(b, entry->status == FIM_ENTRY_SKIPPED ? fim_skip_reason_name(entry->reason) : NULL,
                 ",");
        add_metadata(b, entry);
        add_name_cell(b, entry->link_target, ",");
        add_cell(b, entry->hash, ",");
        fim_buffer cell = {0};
        for (size_t j = 0; j < entry->stream_count; j++) {
            const fim_stream *stream = &entry->streams[j];
            add_stream_name(&cell, j, stream->name);
            fim_buffer_format(&cell, ":%" PRIu64 ":%s", stream->size, stream->hash);
        }
        end_cell(b, &cell, "\n");
    }
}

void fim_csv_findings(fim_buffer *b, const fim_findings *findings) {
    fim_buffer_add(b, "result,path,old_path,fields,old_type,new_type,error,baseline_error,"
                      "reason,streams\n");
    for (size_t i = 0; i < findings->count; i++) {
        const fim_finding *finding = &findings->items[i];
        add_cell(b, fim_result_name(finding->result), ",");
        add_name_cell(b, finding->path, ",");
        add_name_cell(b, finding->old_path, ",");
        fim_buffer cell = {0};
        for (size_t j = 0; j < finding->fields.count; j++) {
            fim_buffer_add(&cell, j == 0 ? "" : ";");
            add_name(&cell, finding->fields.items[j]);
        }
        end_cell(b, &cell, ",");
        add_cell(b, finding->type_differs ? fim_type_name(finding->old_type) : NULL, ",");
        add_cell(b, finding->type_differs ? fim_type_name(finding->new_type) : NULL, ",");
        add_cell(b, finding->error != FIM_OK ? fim_error_name(finding->error) : NULL, ",");
        add_cell(b,
                 finding->baseline_error != FIM_OK ? fim_error_name(finding->baseline_error) : NULL,
                 ",");
        add_cell(b, fim_reason_name(finding->reason), ",");
        for (size_t j = 0; j < finding->streams.count; j++) {
            const fim_stream_change *change = &finding->streams.items[j];
            add_stream_name(&cell, j, change->name);
            fim_buffer_format(&cell, ":%s:", fim_stream_change_name(change->kind));
            if (change->kind != FIM_STREAM_ADDED) {
                fim_buffer_format(&cell, "%" PRIu64, change->old_size);
            }
            fim_buffer_add(&cell, ":");
            if (change->kind != FIM_STREAM_REMOVED) {
                fim_buffer_format(&cell, "%" PRIu64, change->new_size);
            }
        }
        end_cell(b, &cell, "\n");
    }
}
