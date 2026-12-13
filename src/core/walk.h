#ifndef FIM_CORE_WALK_H
#define FIM_CORE_WALK_H

#include <stdbool.h>

#include "core/exclude.h"
#include "core/status.h"
#include "fs/fs.h"

typedef struct {
    fim_open_options open;
    bool cross_mounts;
    const fim_exclude *exclude; /* may be NULL */
} fim_walk_options;

typedef struct {
    const char *path;  /* relative to the root, with "/" separators; "" for the root itself */
    fim_status status; /* why the object could not be read, or FIM_OK */
    fim_node *node;    /* NULL if status is not FIM_OK; otherwise the visitor may read it */
    bool not_entered;  /* a directory on another filesystem than the root */
} fim_walk_entry;

/* The entry is valid only during the call. Anything but FIM_OK stops the walk. */
typedef fim_status (*fim_walk_visitor)(void *context, const fim_walk_entry *entry);

/*
 * Visits everything below the open directory root once, in the order of the bytes of the relative
 * path. Excluded objects are not visited or opened. An object that cannot be read is visited with
 * its error, and the walk continues. The root is visited only if it cannot be listed.
 *
 * Returns the visitor's status if that stopped the walk, or FIM_ERR_NO_MEMORY. root stays open.
 */
fim_status fim_walk(const fim_node *root, const fim_walk_options *options, fim_walk_visitor visitor,
                    void *context);

#endif
