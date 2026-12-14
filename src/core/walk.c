/* SPDX-License-Identifier: Apache-2.0 */
#include "core/walk.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "core/interrupt.h"
#include "core/progress.h"

typedef struct directory directory;

/*
 * A directory's contents sort as if its name ended in "/", which can put siblings between the
 * directory and its contents: "a", "a-b", "a/c". So a directory gives two steps.
 */
typedef struct {
    const char *name;            /* owned by the list, like the entry */
    const fim_dir_entry *listed; /* not set in a search key */
    bool is_directory;
    bool is_contents;
    directory *contents; /* set when the directory itself has been visited */
} step;

struct directory {
    directory *parent;
    fim_node node;
    fim_dir_list list;
    step *steps;
    size_t step_count;
    size_t next_step;
    size_t path_length;
    uint32_t depth; /* 0 for the root */
};

typedef struct {
    const fim_walk_options *options;
    fim_walk_visitor visitor;
    void *context;
    uint64_t root_volume;
    /* One buffer for all levels: a copy per level would need quadratic memory in deep trees. */
    char *path;
    size_t path_capacity;
} walker;

static int compare_steps(const void *left, const void *right) {
    const step *a = left;
    const step *b = right;
    const unsigned char *x = (const unsigned char *)a->name;
    const unsigned char *y = (const unsigned char *)b->name;
    while (*x != '\0' && *x == *y) {
        x++;
        y++;
    }
    /* Names never contain "/", so this cannot be confused with a real character. */
    int p = *x == '\0' && a->is_contents ? '/' : *x;
    int q = *y == '\0' && b->is_contents ? '/' : *y;
    return p - q;
}

static fim_status make_steps(directory *dir) {
    size_t count = dir->list.count;
    if (count == 0) {
        return FIM_OK;
    }
    if (count > SIZE_MAX / 2) {
        return FIM_ERR_NO_MEMORY;
    }
    dir->steps = calloc(2 * count, sizeof *dir->steps);
    if (dir->steps == NULL) {
        return FIM_ERR_NO_MEMORY;
    }

    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        const fim_dir_entry *entry = &dir->list.entries[i];
        step visit = {.name = entry->name, .listed = entry, .is_directory = entry->is_directory};
        dir->steps[used++] = visit;
        if (entry->is_directory) {
            visit.is_contents = true;
            dir->steps[used++] = visit;
        }
    }
    qsort(dir->steps, used, sizeof *dir->steps, compare_steps);

    /* A directory that changes while it is listed can return a name twice. */
    dir->step_count = 1;
    for (size_t i = 1; i < used; i++) {
        if (compare_steps(&dir->steps[dir->step_count - 1], &dir->steps[i]) != 0) {
            dir->steps[dir->step_count++] = dir->steps[i];
        }
    }
    return FIM_OK;
}

/* Frees the directory and contents that were never entered. Nesting here is at most one level. */
static void directory_free(directory *dir) {
    if (dir == NULL) {
        return;
    }
    for (size_t i = dir->next_step; i < dir->step_count; i++) {
        directory_free(dir->steps[i].contents);
    }
    free(dir->steps);
    fim_fs_list_free(&dir->list);
    (void)fim_fs_close(&dir->node); /* only read from, so nothing can be lost */
    free(dir);
}

/* Lists an open directory. On success takes over *node; the caller sets path_length. */
static fim_status directory_new(const walker *w, fim_node *node, directory *parent,
                                directory **result) {
    *result = NULL;
    directory *dir = calloc(1, sizeof *dir);
    if (dir == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    fim_status status = fim_fs_list(node, w->options->open.follow_symlinks, &dir->list);
    if (status == FIM_OK) {
        status = make_steps(dir);
    }
    if (status != FIM_OK) {
        directory_free(dir);
        return status;
    }
    dir->parent = parent;
    dir->node = *node;
    *result = dir;
    return FIM_OK;
}

/* Sets w->path to the path of an entry of dir. */
static fim_status set_path(walker *w, const directory *dir, const char *name, size_t *length) {
    size_t start = dir->path_length == 0 ? 0 : dir->path_length + 1;
    size_t name_length = strlen(name);
    if (name_length >= SIZE_MAX / 2 - start) {
        return FIM_ERR_NO_MEMORY;
    }
    size_t needed = start + name_length + 1;
    if (needed > w->path_capacity) {
        char *grown = realloc(w->path, 2 * needed);
        if (grown == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        w->path = grown;
        w->path_capacity = 2 * needed;
    }
    if (start > 0) {
        w->path[start - 1] = '/';
    }
    memcpy(w->path + start, name, name_length + 1);
    *length = start + name_length;
    return FIM_OK;
}

static bool is_same_directory(const fim_metadata *a, const fim_metadata *b) {
    return a->volume == b->volume && a->file_id[0] == b->file_id[0] &&
           a->file_id[1] == b->file_id[1];
}

static bool is_inside_itself(const directory *dir, const fim_node *node) {
    for (; dir != NULL; dir = dir->parent) {
        if (is_same_directory(&dir->node.metadata, &node->metadata)) {
            return true;
        }
    }
    return false;
}

/*
 * Opens an entry and, for a directory that will be entered, lists it into *contents. Sets what the
 * visitor needs to know except entry->node.
 */
static fim_status open_entry(const walker *w, directory *dir, const step *current, fim_node *node,
                             fim_walk_entry *entry, directory **contents) {
    if (current->listed->is_offline && !w->options->open.include_offline) {
        /* Even opening it could start a download, so the listing has to do. Only files are marked.
         */
        *node = (fim_node){.metadata = {.type = FIM_TYPE_REGULAR,
                                        .size = current->listed->size,
                                        .modified = current->listed->modified}};
        entry->type = FIM_TYPE_REGULAR;
        entry->metadata = &node->metadata;
        return FIM_ERR_OFFLINE;
    }
    fim_status status = fim_fs_open_at(&dir->node, current->name, &w->options->open, node);
    /* The type of a directory decides its place in the order, so it gets no second chance. */
    if (status == FIM_ERR_CHANGED && !current->is_directory) {
        entry->retried = true;
        status = fim_fs_open_at(&dir->node, current->name, &w->options->open, node);
    }
    entry->type = node->metadata.type;
    entry->metadata = entry->type == FIM_TYPE_UNKNOWN ? NULL : &node->metadata;
    if (status != FIM_OK) {
        return status;
    }

    bool is_directory = node->metadata.type == FIM_TYPE_DIRECTORY;
    if (is_directory != current->is_directory) {
        status = FIM_ERR_CHANGED; /* the order and the exclusions were based on the old type */
    } else if (is_directory && is_inside_itself(dir, node)) {
        status = FIM_ERR_DIRECTORY_LOOP;
    } else if (is_directory && !w->options->cross_mounts &&
               node->metadata.volume != w->root_volume) {
        entry->limit = FIM_NOT_ENTERED_MOUNT;
    } else if (is_directory && w->options->max_depth != 0 &&
               dir->depth + 1 >= w->options->max_depth) {
        entry->limit = FIM_NOT_ENTERED_DEPTH;
    } else if (is_directory) {
        status = directory_new(w, node, dir, contents);
    }
    if (status != FIM_OK) {
        (void)fim_fs_close(node); /* the first error is the useful one */
    }
    return status;
}

/*
 * Tests the object at w->path against options->exclude_files. A link is not a regular file, even if
 * links are followed. If it cannot tell, the object is visited, and any error reported, as usual.
 */
static bool is_excluded_file(const walker *w, const directory *dir, const step *current) {
    const fim_walk_options *options = w->options;
    size_t i = 0;
    while (i < options->exclude_file_count && strcmp(options->exclude_files[i], w->path) != 0) {
        i++;
    }
    if (i == options->exclude_file_count) {
        return false;
    }
    if (current->listed->is_offline) { /* only files are marked */
        return true;
    }
    fim_node node;
    /* A file that cannot be opened has still been examined, so the status does not matter. */
    (void)fim_fs_open_at(&dir->node, current->name, &(fim_open_options){0}, &node);
    bool is_file = node.metadata.type == FIM_TYPE_REGULAR;
    (void)fim_fs_close(&node); /* only read from, so nothing can be lost */
    return is_file;
}

static fim_status visit(walker *w, directory *dir, const step *current) {
    size_t length = 0;
    fim_status status = set_path(w, dir, current->name, &length);
    if (status != FIM_OK) {
        return status;
    }
    fim_walk_entry entry = {.path = w->path, .parent = &dir->node, .name = current->name};
    entry.type = current->is_directory ? FIM_TYPE_DIRECTORY : FIM_TYPE_UNKNOWN;
    if (fim_exclude_matches(w->options->exclude, w->path, current->is_directory)) {
        entry.excluded = FIM_EXCLUDED;
    } else if (is_excluded_file(w, dir, current)) {
        entry.excluded = FIM_EXCLUDED;
        entry.type = FIM_TYPE_REGULAR;
    } else if (fim_exclude_matches(w->options->extra_exclude, w->path, current->is_directory)) {
        entry.excluded = FIM_EXCLUDED_EXTRA;
    }
    if (entry.excluded != FIM_NOT_EXCLUDED) {
        if (!w->options->report_excluded) {
            return FIM_OK;
        }
        return w->visitor(w->context, &entry);
    }

    fim_node node;
    directory *contents = NULL;
    entry.status = open_entry(w, dir, current, &node, &entry, &contents);
    if (entry.status == FIM_OK) {
        entry.node = contents != NULL ? &contents->node : &node;
    }
    fim_progress_add(entry.type == FIM_TYPE_DIRECTORY ? 0 : 1, 0);
    status = w->visitor(w->context, &entry);

    if (contents != NULL) {
        contents->path_length = length;
        contents->depth = dir->depth + 1;
        step key = {.name = current->name, .is_contents = true};
        step *later = bsearch(&key, dir->steps, dir->step_count, sizeof *dir->steps, compare_steps);
        if (later != NULL) { /* always true: this entry was listed as a directory */
            later->contents = contents;
        } else {
            directory_free(contents);
        }
    } else if (entry.status == FIM_OK) {
        (void)fim_fs_close(&node); /* only read from, so nothing can be lost */
    }
    return status;
}

static fim_status walk_from(walker *w, directory *root) {
    directory *dir = root;
    fim_status status = FIM_OK;
    /* The stack is the chain of parents, not recursion: trees can be thousands of levels deep. */
    while (dir != NULL) {
        if (status != FIM_OK || dir->next_step == dir->step_count) {
            directory *finished = dir;
            dir = dir->parent;
            directory_free(finished);
            continue;
        }
        if (fim_interrupted()) {
            status = FIM_ERR_INTERRUPTED;
            continue;
        }
        step *current = &dir->steps[dir->next_step++];
        if (!current->is_contents) {
            status = visit(w, dir, current);
        } else if (current->contents != NULL) {
            dir = current->contents;
        }
    }
    return status;
}

fim_status fim_walk(const fim_node *root, const fim_walk_options *options, fim_walk_visitor visitor,
                    void *context) {
    walker w = {.options = options,
                .visitor = visitor,
                .context = context,
                .root_volume = root->metadata.volume};

    fim_node borrowed = *root;
    directory *dir;
    fim_status status = directory_new(&w, &borrowed, NULL, &dir);
    if (status != FIM_OK) {
        fim_walk_entry entry = {.path = "", .status = status};
        return visitor(context, &entry);
    }
    /* The caller keeps the handle and the link text. */
    dir->node.is_open = false;
    dir->node.link_target = NULL;
    status = walk_from(&w, dir);
    free(w.path);
    return status;
}
