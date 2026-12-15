/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_EXCLUDE_H
#define FIM_CORE_EXCLUDE_H

/*
 * Exclusion patterns with gitignore semantics, spec section 4.6:
 *
 *   *  ?  [a-z]  [!a-z]   match within one path segment
 *   **                    as a whole segment, matches any number of segments
 *   \                     makes the next character literal
 *   leading /             anchors the pattern to the scanned root, as does any inner /
 *   trailing /            matches directories only
 *
 * A pattern that is neither anchored nor contains "/" matches a name at any depth. Re-inclusion
 * with "!" is not supported. Malformed patterns are rejected instead of never matching.
 */

#include <stdbool.h>
#include <stddef.h>

#include "core/status.h"

typedef struct fim_exclude fim_exclude;

/* Returns FIM_ERR_USAGE if the pattern is malformed. */
fim_status fim_exclude_check(const char *pattern);

/*
 * Compiles patterns, which are copied. ignore_case folds ASCII letters only, so that results do
 * not depend on the locale. On success the caller frees *exclude with fim_exclude_free.
 */
fim_status fim_exclude_new(const char *const *patterns, size_t count, bool ignore_case,
                           fim_exclude **exclude);

/*
 * Tests a path relative to the root, with "/" separators. Only the path itself is tested: the
 * caller does not descend into an excluded directory. The time taken is polynomial for every
 * pattern, because patterns stored in a baseline are untrusted. exclude may be NULL.
 */
bool fim_exclude_matches(const fim_exclude *exclude, const char *path, bool is_directory);

/*
 * Tells whether the path or a directory above it is excluded, so that a walk would not get there.
 * path is changed for a moment. exclude may be NULL.
 */
bool fim_exclude_matches_below(const fim_exclude *exclude, char *path, bool is_directory);

/* Accepts NULL. */
void fim_exclude_free(fim_exclude *exclude);

#endif
