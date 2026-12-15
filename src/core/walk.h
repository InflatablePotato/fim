/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_WALK_H
#define FIM_CORE_WALK_H

#include <stdbool.h>
#include <stdint.h>

#include "core/exclude.h"
#include "core/status.h"
#include "fs/fs.h"

typedef struct {
    fim_open_options open;
    bool cross_mounts;
    uint32_t max_depth;         /* objects directly in the root have depth 1; 0 means no limit */
    const fim_exclude *exclude; /* may be NULL */
    const fim_exclude *extra_exclude; /* a second set, tested after the first; may be NULL */
    /* Paths that are excluded like by the first set, but only where they are regular files. */
    const char *const *exclude_files;
    size_t exclude_file_count;
    bool report_excluded; /* also visit excluded objects, without opening them */
} fim_walk_options;

typedef enum {
    FIM_ENTERED = 0,       /* also anything that is not a directory */
    FIM_NOT_ENTERED_MOUNT, /* a directory on another filesystem than the root */
    FIM_NOT_ENTERED_DEPTH  /* a directory at the maximum depth */
} fim_walk_limit;

/* Which set of patterns an object matches. */
typedef enum { FIM_NOT_EXCLUDED = 0, FIM_EXCLUDED, FIM_EXCLUDED_EXTRA } fim_walk_exclusion;

typedef struct {
    const char *path;       /* relative to the root, with "/" separators; "" for the root itself */
    const fim_node *parent; /* the open directory that contains it; NULL for the root */
    const char *name;       /* its name in parent */
    fim_status status;      /* why the object could not be read, or FIM_OK */
    fim_node *node;         /* NULL if status is not FIM_OK; otherwise the visitor may read it */
    fim_file_type type;     /* also set on errors, if known */
    const fim_metadata *metadata; /* also set on errors, if known; otherwise NULL */
    fim_walk_limit limit;
    fim_walk_exclusion
        excluded; /* if it is, type is set only for a directory or a file excluded as such */
    bool retried; /* it has already been opened twice, because it changed the first time */
} fim_walk_entry;

/* The entry is valid only during the call. Anything but FIM_OK stops the walk. */
typedef fim_status (*fim_walk_visitor)(void *context, const fim_walk_entry *entry);

/*
 * Visits everything below the open directory root once, in the order of the bytes of the relative
 * path. Excluded objects are not opened, and visited only if options->report_excluded is set. An
 * object that cannot be read is visited with its error, and the walk continues. The root is visited
 * only if it cannot be listed.
 *
 * Returns the visitor's status if that stopped the walk, FIM_ERR_NO_MEMORY or
 * FIM_ERR_INTERRUPTED. root stays open.
 */
fim_status fim_walk(const fim_node *root, const fim_walk_options *options, fim_walk_visitor visitor,
                    void *context);

#endif
