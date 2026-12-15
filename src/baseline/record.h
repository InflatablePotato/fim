/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_BASELINE_RECORD_H
#define FIM_BASELINE_RECORD_H

#include <stdbool.h>

#include "baseline/baseline.h"
#include "core/hash_file.h"
#include "core/walk.h"

/*
 * Describes an object that a walk visits, as a baseline would record it. Problems with the object
 * itself become part of the description. read_content tells whether to hash a regular file and
 * the streams of a file or directory; without it, the entry has neither. open must be the options
 * of the walk, and hasher reads the files.
 *
 * Fails only with FIM_ERR_NO_MEMORY, FIM_ERR_CRYPTO or FIM_ERR_INTERRUPTED. On success the caller
 * calls fim_entry_free.
 */
fim_status fim_record_object(fim_hasher *hasher, const fim_walk_entry *object,
                             const fim_open_options *open, fim_algorithm algorithm,
                             bool read_content, fim_entry *entry);

/* Finds the name of this computer, as valid text. The caller frees *host. */
fim_status fim_copy_host_name(char **host);

#endif
