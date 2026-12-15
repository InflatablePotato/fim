/* SPDX-License-Identifier: Apache-2.0 */
#include "baseline/baseline.h"

#include <stdlib.h>
#include <string.h>

static const char *const type_names[FIM_TYPE_COUNT] = {
    [FIM_TYPE_UNKNOWN] = "unknown",
    [FIM_TYPE_REGULAR] = "regular",
    [FIM_TYPE_DIRECTORY] = "directory",
    [FIM_TYPE_SYMLINK] = "symlink",
    [FIM_TYPE_FIFO] = "fifo",
    [FIM_TYPE_SOCKET] = "socket",
    [FIM_TYPE_CHAR_DEVICE] = "char_device",
    [FIM_TYPE_BLOCK_DEVICE] = "block_device",
    [FIM_TYPE_OTHER] = "other",
};

const char *const fim_count_type_names[FIM_COUNT_TYPES] = {
    [FIM_COUNT_REGULAR] = "regular",
    [FIM_COUNT_DIRECTORY] = "directory",
    [FIM_COUNT_SYMLINK] = "symlink",
    [FIM_COUNT_OTHER] = "other",
};

static const char *const platform_names[FIM_PLATFORM_COUNT] = {
    [FIM_PLATFORM_LINUX] = "linux",
    [FIM_PLATFORM_WINDOWS] = "windows",
    [FIM_PLATFORM_MACOS] = "macos",
};

static const char *const skip_names[FIM_SKIP_COUNT] = {
    [FIM_SKIP_PLACEHOLDER] = "cloud_placeholder",
    [FIM_SKIP_PSEUDO_FS] = "pseudo_filesystem",
};

static const struct {
    fim_status status;
    const char *name;
} error_names[] = {
    {FIM_ERR_IO, "EIO"}, /* first: the default */
    {FIM_ERR_PERMISSION, "EACCES"},
    {FIM_ERR_NOT_FOUND, "ENOENT"},
    {FIM_ERR_IN_USE, "EBUSY"},
    {FIM_ERR_SYMLINK_LOOP, "ELOOP"},
    {FIM_ERR_TOO_MANY_OPEN, "EMFILE"},
    {FIM_ERR_NAME_TOO_LONG, "ENAMETOOLONG"},
    {FIM_ERR_NAME_ENCODING, "EILSEQ"},
    {FIM_ERR_CHANGED, "CHANGED"},
    {FIM_ERR_MAY_HAVE_CHANGED, "IN_USE"},
    {FIM_ERR_DIRECTORY_LOOP, "DIRECTORY_LOOP"},
    {FIM_ERR_UNSUPPORTED_REPARSE, "UNSUPPORTED_REPARSE"},
};

const char *const fim_win_attr_names[3] = {"readonly", "hidden", "system"};

/* Returns the position of name, or count. */
static int find_name(const char *const *names, int count, const char *name) {
    int i = 0;
    while (i < count && strcmp(names[i], name) != 0) {
        i++;
    }
    return i;
}

const char *fim_type_name(fim_file_type type) {
    return type_names[type];
}

bool fim_type_from_name(const char *name, fim_file_type *type) {
    int found = find_name(type_names, FIM_TYPE_COUNT, name);
    *type = found < FIM_TYPE_COUNT ? (fim_file_type)found : FIM_TYPE_UNKNOWN;
    return found < FIM_TYPE_COUNT;
}

const char *fim_platform_name(fim_platform platform) {
    return platform_names[platform];
}

bool fim_platform_from_name(const char *name, fim_platform *platform) {
    int found = find_name(platform_names, FIM_PLATFORM_COUNT, name);
    *platform = found < FIM_PLATFORM_COUNT ? (fim_platform)found : FIM_PLATFORM_LINUX;
    return found < FIM_PLATFORM_COUNT;
}

const char *fim_skip_reason_name(fim_skip_reason reason) {
    return skip_names[reason];
}

bool fim_skip_reason_from_name(const char *name, fim_skip_reason *reason) {
    int found = find_name(skip_names, FIM_SKIP_COUNT, name);
    *reason = found < FIM_SKIP_COUNT ? (fim_skip_reason)found : FIM_SKIP_PLACEHOLDER;
    return found < FIM_SKIP_COUNT;
}

const char *fim_error_name(fim_status error) {
    for (size_t i = 0; i < sizeof error_names / sizeof error_names[0]; i++) {
        if (error_names[i].status == error) {
            return error_names[i].name;
        }
    }
    return error_names[0].name;
}

bool fim_error_from_name(const char *name, fim_status *error) {
    for (size_t i = 0; i < sizeof error_names / sizeof error_names[0]; i++) {
        if (strcmp(error_names[i].name, name) == 0) {
            *error = error_names[i].status;
            return true;
        }
    }
    return false;
}

fim_status fim_copy_text(const char *text, char **copy) {
    size_t size = strlen(text) + 1;
    *copy = malloc(size);
    if (*copy == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    memcpy(*copy, text, size);
    return FIM_OK;
}

static fim_count_type count_type(fim_file_type type) {
    switch (type) {
    case FIM_TYPE_REGULAR:
        return FIM_COUNT_REGULAR;
    case FIM_TYPE_DIRECTORY:
        return FIM_COUNT_DIRECTORY;
    case FIM_TYPE_SYMLINK:
        return FIM_COUNT_SYMLINK;
    default:
        return FIM_COUNT_OTHER;
    }
}

fim_status fim_baseline_append(fim_baseline *baseline, fim_entry *entry) {
    if (baseline->entry_count == baseline->entry_capacity) {
        size_t grown = baseline->entry_capacity == 0 ? 64 : baseline->entry_capacity * 2;
        fim_entry *entries = grown > SIZE_MAX / sizeof *entries
                                 ? NULL
                                 : realloc(baseline->entries, grown * sizeof *entries);
        if (entries == NULL) {
            fim_entry_free(entry);
            return FIM_ERR_NO_MEMORY;
        }
        baseline->entries = entries;
        baseline->entry_capacity = grown;
    }
    fim_baseline_counts *counts = &baseline->counts;
    counts->types[count_type(entry->type)]++;
    switch (entry->status) {
    case FIM_ENTRY_OK:
        counts->ok++;
        break;
    case FIM_ENTRY_ERROR:
        counts->errors++;
        break;
    case FIM_ENTRY_SKIPPED:
        counts->skipped[entry->reason]++;
        break;
    }
    counts->hashed += entry->hash != NULL ? 1 : 0;
    baseline->entries[baseline->entry_count++] = *entry;
    *entry = (fim_entry){0};
    return FIM_OK;
}

void fim_entry_free_streams(fim_entry *entry) {
    for (size_t i = 0; i < entry->stream_count; i++) {
        free(entry->streams[i].name);
        free(entry->streams[i].hash);
    }
    free(entry->streams);
    entry->streams = NULL;
    entry->stream_count = 0;
    entry->has_streams = false;
}

void fim_entry_free(fim_entry *entry) {
    free(entry->path);
    free(entry->owner_sid);
    free(entry->link_target);
    free(entry->hash);
    for (size_t i = 0; i < entry->xattr_count; i++) {
        free(entry->xattrs[i].name);
        free(entry->xattrs[i].value);
    }
    free(entry->xattrs);
    fim_entry_free_streams(entry);
    *entry = (fim_entry){0};
}

/* Like fim_copy_text, but a text that is absent stays absent. */
static fim_status copy_optional(const char *text, char **copy) {
    *copy = NULL;
    return text == NULL ? FIM_OK : fim_copy_text(text, copy);
}

fim_status fim_entry_copy(const fim_entry *entry, fim_entry *copy) {
    *copy = *entry;
    copy->path = copy->owner_sid = copy->link_target = copy->hash = NULL;
    copy->xattrs = NULL;
    copy->xattr_count = 0;
    copy->streams = NULL;
    copy->stream_count = 0;
    fim_status status = copy_optional(entry->path, &copy->path);
    if (status == FIM_OK) {
        status = copy_optional(entry->owner_sid, &copy->owner_sid);
    }
    if (status == FIM_OK) {
        status = copy_optional(entry->link_target, &copy->link_target);
    }
    if (status == FIM_OK) {
        status = copy_optional(entry->hash, &copy->hash);
    }
    if (status == FIM_OK && entry->xattr_count > 0) {
        copy->xattrs = calloc(entry->xattr_count, sizeof *copy->xattrs);
        status = copy->xattrs == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    }
    for (size_t i = 0; status == FIM_OK && i < entry->xattr_count; i++) {
        fim_xattr *xattr = &copy->xattrs[copy->xattr_count++];
        status = copy_optional(entry->xattrs[i].name, &xattr->name);
        if (status == FIM_OK) {
            status = copy_optional(entry->xattrs[i].value, &xattr->value);
        }
    }
    if (status == FIM_OK && entry->stream_count > 0) {
        copy->streams = calloc(entry->stream_count, sizeof *copy->streams);
        status = copy->streams == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    }
    for (size_t i = 0; status == FIM_OK && i < entry->stream_count; i++) {
        fim_stream *stream = &copy->streams[copy->stream_count++];
        stream->size = entry->streams[i].size;
        status = copy_optional(entry->streams[i].name, &stream->name);
        if (status == FIM_OK) {
            status = copy_optional(entry->streams[i].hash, &stream->hash);
        }
    }
    if (status != FIM_OK) {
        fim_entry_free(copy);
    }
    return status;
}

static void free_texts(char **texts, size_t count) {
    for (size_t i = 0; i < count; i++) {
        free(texts[i]);
    }
    free(texts);
}

void fim_baseline_free(fim_baseline *baseline) {
    for (size_t i = 0; i < baseline->entry_count; i++) {
        fim_entry_free(&baseline->entries[i]);
    }
    free(baseline->entries);
    const fim_baseline_options *options = &baseline->options;
    free_texts(options->exclude, options->exclude_count);
    free_texts(options->exclude_files, options->exclude_file_count);
    free_texts(options->xattr_names, options->xattr_name_count);
    free(baseline->fim_version);
    free(baseline->id);
    free(baseline->created);
    free(baseline->host);
    free(baseline->root);
    *baseline = (fim_baseline){0};
}
