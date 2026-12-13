#ifndef FIM_BASELINE_RECORD_H
#define FIM_BASELINE_RECORD_H

#include <stdbool.h>

#include "baseline/baseline.h"
#include "core/walk.h"

/*
 * Describes an object that a walk visits, as a baseline would record it. Problems with the object
 * itself become part of the description. read_content tells whether to hash a regular file; without
 * it, the entry has no hash. open must be the options of the walk.
 *
 * Fails only with FIM_ERR_NO_MEMORY, FIM_ERR_CRYPTO or FIM_ERR_INTERRUPTED. On success the caller
 * calls fim_entry_free.
 */
fim_status fim_record_object(const fim_walk_entry *object, const fim_open_options *open,
                             fim_algorithm algorithm, bool read_content, fim_entry *entry);

#endif
