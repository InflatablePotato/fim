/* SPDX-License-Identifier: Apache-2.0 */
#include "baseline/record.h"

#include <stdlib.h>
#include <string.h>

#include "core/hash_file.h"
#include "core/path.h"
#include "crypto/base64.h"

static bool is_fatal(fim_status status) {
    return status == FIM_ERR_NO_MEMORY || status == FIM_ERR_CRYPTO || status == FIM_ERR_INTERRUPTED;
}

static void set_time(fim_time time, fim_entry *entry) {
    const int64_t limit = INT64_MAX / 1000000000; /* leaves room for the nanoseconds */
    if (time.seconds >= -limit && time.seconds < limit) {
        entry->has_mtime = true;
        entry->mtime_ns = time.seconds * 1000000000 + time.nanoseconds;
    }
}

/* From the Windows headers, which only the filesystem layer can use. */
static unsigned select_win_attrs(uint32_t attributes) {
    enum { READONLY = 0x1, HIDDEN = 0x2, SYSTEM = 0x4 };
    return ((attributes & READONLY) != 0 ? (unsigned)FIM_WIN_READONLY : 0U) |
           ((attributes & HIDDEN) != 0 ? (unsigned)FIM_WIN_HIDDEN : 0U) |
           ((attributes & SYSTEM) != 0 ? (unsigned)FIM_WIN_SYSTEM : 0U);
}

static fim_status set_metadata(const fim_metadata *metadata, fim_entry *entry) {
    entry->has_size = true;
    entry->size = metadata->size;
    set_time(metadata->modified, entry);
    entry->has_nlink = true;
    entry->nlink = metadata->link_count;
    entry->has_mode = metadata->has_mode;
    if (metadata->has_mode) {
        entry->mode = metadata->mode;
        entry->uid = metadata->uid;
        entry->gid = metadata->gid;
    }
    entry->has_win_attrs = metadata->has_attributes;
    if (metadata->has_attributes) {
        entry->win_attrs = select_win_attrs(metadata->attributes);
    }
    return metadata->owner_sid[0] == '\0' ? FIM_OK
                                          : fim_copy_text(metadata->owner_sid, &entry->owner_sid);
}

static fim_status set_link_target(const fim_node *node, fim_entry *entry) {
    if (node->followed_link) {
        /* The path of the open object, not the text of the link. It can be unknown. */
        return node->is_open ? fim_fs_handle_path(node, &entry->link_target) : FIM_OK;
    }
    return node->link_target == NULL || node->link_target[0] == '\0'
               ? FIM_OK
               : fim_copy_text(node->link_target, &entry->link_target);
}

static fim_status set_xattrs(const fim_node *node, fim_entry *entry) {
    entry->has_xattrs = node->has_xattrs;
    if (node->xattr_count == 0) {
        return FIM_OK;
    }
    entry->xattrs = calloc(node->xattr_count, sizeof *entry->xattrs);
    if (entry->xattrs == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    for (size_t i = 0; i < node->xattr_count; i++) {
        const fim_node_xattr *from = &node->xattrs[i];
        fim_xattr *to = &entry->xattrs[entry->xattr_count++];
        fim_status status = fim_copy_text(from->name, &to->name);
        if (status == FIM_OK) {
            status = fim_base64_encode(from->value, from->size, &to->value);
        }
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

static fim_status hash_stream(fim_hasher *hasher, const fim_node *node, const char *name,
                              fim_algorithm algorithm, fim_stream *stream) {
    fim_node opened;
    fim_status status = fim_fs_open_stream(node, name, &opened);
    if (status != FIM_OK) {
        return status == FIM_ERR_NOT_FOUND ? FIM_ERR_CHANGED : status; /* it was listed */
    }
    char hash[FIM_DIGEST_TEXT_SIZE];
    stream->size = opened.metadata.size;
    status = fim_hash_node(hasher, &opened, algorithm, hash);
    (void)fim_fs_close(&opened); /* only read from, so nothing can be lost */
    if (status == FIM_OK) {
        status = fim_copy_text(name, &stream->name);
    }
    return status == FIM_OK ? fim_copy_text(hash, &stream->hash) : status;
}

static bool is_same_list(const fim_stream_list *list, const fim_entry *entry) {
    bool same = list->supported && list->count == entry->stream_count;
    for (size_t i = 0; same && i < list->count; i++) {
        same = strcmp(list->items[i].name, entry->streams[i].name) == 0 &&
               list->items[i].size == entry->streams[i].size;
    }
    return same;
}

static fim_status hash_streams(fim_hasher *hasher, const fim_node *node, fim_algorithm algorithm,
                               fim_entry *entry) {
    fim_stream_list list;
    fim_status status = fim_fs_list_streams(node, &list);
    if (status != FIM_OK || !list.supported) {
        return status;
    }
    entry->has_streams = true;
    if (list.count > 0) {
        entry->streams = calloc(list.count, sizeof *entry->streams);
        status = entry->streams == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    }
    for (size_t i = 0; status == FIM_OK && i < list.count; i++) {
        status = hash_stream(hasher, node, list.items[i].name, algorithm,
                             &entry->streams[entry->stream_count++]);
    }
    bool any = list.count > 0;
    fim_fs_stream_list_free(&list);
    if (status != FIM_OK || !any) {
        return status;
    }
    /* One that was added, removed or rewritten meanwhile. */
    status = fim_fs_list_streams(node, &list);
    if (status == FIM_OK) {
        status = is_same_list(&list, entry) ? FIM_OK : FIM_ERR_CHANGED;
        fim_fs_stream_list_free(&list);
    }
    return status;
}

/* Tries once more if the streams changed. On failure the caller frees what the entry has. */
static fim_status set_streams(fim_hasher *hasher, const fim_node *node, fim_algorithm algorithm,
                              fim_entry *entry) {
    fim_status status = hash_streams(hasher, node, algorithm, entry);
    if (fim_status_is_change(status)) {
        fim_entry_free_streams(entry);
        status = hash_streams(hasher, node, algorithm, entry);
    }
    return status;
}

/* Finds out what cannot be known without opening the object. */
static fim_status read_object(fim_hasher *hasher, const fim_walk_entry *object,
                              const fim_open_options *open, fim_algorithm algorithm,
                              bool read_content, fim_entry *entry) {
    if (object->status != FIM_OK) {
        return object->status;
    }
    fim_node *node = object->node;
    if (read_content && object->type == FIM_TYPE_REGULAR) {
        char hash[FIM_DIGEST_TEXT_SIZE];
        fim_status status = fim_hash_with_retry(hasher, object->parent, object->name, open,
                                                object->retried, node, algorithm, hash);
        if (status == FIM_OK) {
            status = fim_copy_text(hash, &entry->hash);
        }
        if (status != FIM_OK) {
            return status;
        }
    }
    /* Only now, because a second attempt at hashing opens the file again. */
    fim_status status = FIM_OK;
    if (read_content && (object->type == FIM_TYPE_REGULAR || object->type == FIM_TYPE_DIRECTORY)) {
        status = set_streams(hasher, node, algorithm, entry);
    }
    if (status == FIM_OK) {
        status = set_xattrs(node, entry);
    }
    return status == FIM_OK ? set_link_target(node, entry) : status;
}

fim_status fim_record_object(fim_hasher *hasher, const fim_walk_entry *object,
                             const fim_open_options *open, fim_algorithm algorithm,
                             bool read_content, fim_entry *entry) {
    *entry = (fim_entry){0};
    fim_status status = read_object(hasher, object, open, algorithm, read_content, entry);
    if (status != FIM_OK) {
        fim_entry_free(entry); /* no hash or link target of something that could not be read */
        if (is_fatal(status)) {
            return status;
        }
    }
    entry->type = object->type;
    /* Also known for most objects that cannot be read. A second attempt can have found another. */
    const fim_metadata *metadata = status == FIM_OK ? &object->node->metadata : object->metadata;
    bool is_known = metadata != NULL && metadata->type == object->type;
    if (fim_status_is_skip(status)) {
        entry->status = FIM_ENTRY_SKIPPED;
        entry->reason = status == FIM_ERR_OFFLINE ? FIM_SKIP_PLACEHOLDER : FIM_SKIP_PSEUDO_FS;
        if (is_known) {
            entry->has_size = true;
            entry->size = metadata->size;
            set_time(metadata->modified, entry);
        }
        return fim_copy_text(object->path, &entry->path);
    }
    if (status != FIM_OK) {
        entry->status = FIM_ENTRY_ERROR;
        entry->error = status;
    }
    status = is_known ? set_metadata(metadata, entry) : FIM_OK;
    return status == FIM_OK ? fim_copy_text(object->path, &entry->path) : status;
}

fim_status fim_copy_host_name(char **host) {
    char *name;
    fim_status status = fim_fs_host_name(&name);
    if (status != FIM_OK) {
        return status;
    }
    /* It is only shown to people, so bytes that are not valid text can be replaced. */
    fim_path_text text;
    status = fim_path_encode(name[0] == '\0' ? "unknown" : name, false, &text);
    free(name);
    if (status == FIM_OK) {
        status = fim_copy_text(text.path != NULL ? text.path : text.path_display, host);
        fim_path_text_free(&text);
    }
    return status;
}
