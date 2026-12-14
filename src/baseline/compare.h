/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_BASELINE_COMPARE_H
#define FIM_BASELINE_COMPARE_H

/*
 * Compares a baseline with the objects that a walk visits or with another baseline, spec sections
 * 4.3, 4.5 and 7.3. Both are in the same order, so this is one pass through the two lists. Only the
 * baseline, the differences and what is needed to infer renames are in memory.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "baseline/baseline.h"
#include "baseline/findings.h"
#include "core/exclude.h"
#include "core/similar.h"
#include "core/walk.h"

typedef struct {
    uint64_t results[FIM_RESULT_COUNT];
    uint64_t excluded;             /* objects that match the exclusions of the baseline */
    uint64_t streams_not_compared; /* entries of which only one side has streams */
    bool differences;
    bool xattr_names_differ; /* the baseline and the scan have different lists of attributes */
    bool incomplete;         /* something was not compared that should have been */
} fim_compare_totals;

typedef struct {
    const fim_baseline *baseline;   /* must outlive the comparison */
    fim_platform platform;          /* of the scanned system */
    const char *const *xattr_names; /* the attributes that the scan collects, in ascending order */
    size_t xattr_name_count;
    const char *const *patterns; /* valid exclusion patterns for this scan only */
    size_t pattern_count;
    bool patterns_ignore_case;
    bool keep_unchanged; /* also make findings with FIM_RESULT_OK */
    bool ignore_content; /* the hashes have different algorithms */
    bool incomplete;     /* something else already makes the comparison incomplete */
    /* Tells whether an entry that was not found would have been found if it existed. NULL: always.
     */
    bool (*is_covered)(void *context, const fim_entry *old);
    void *context;
} fim_compare_options;

typedef struct fim_comparison fim_comparison;

/* On success the caller calls fim_compare_free. */
fim_status fim_compare_new(const fim_compare_options *options, fim_comparison **comparison);

/* One object of the scanned tree, in the order of the paths. */
typedef struct {
    const char *path;
    fim_file_type type;
    fim_walk_exclusion excluded;
    fim_walk_limit limit;
    bool has_size;
    uint64_t size;
    bool not_covered; /* the baseline could not contain it, whether it existed or not */
    /* Describes it, like fim_record_object. Not called if it is excluded. */
    fim_status (*record)(void *context, bool read_content, fim_entry *entry);
    void *context;
} fim_compare_object;

fim_status fim_compare_next(fim_comparison *comparison, const fim_compare_object *object);

/*
 * Reports what is left in the baseline, after the last object, and infers renames. Until then, a
 * rename is a deletion and a creation.
 */
fim_status fim_compare_finish(fim_comparison *comparison);

/* In the order of their paths. The caller can move them out. */
fim_findings *fim_compare_findings(fim_comparison *comparison);

/*
 * Deleted and new paths that look the same. Complete after fim_compare_finish, and always empty if
 * both sides are from the same platform and it is not macOS.
 */
typedef struct {
    char *old_path;
    char *new_path;
    fim_similarity similarity;
} fim_similar_pair;

const fim_similar_pair *fim_compare_similar(const fim_comparison *comparison, size_t *count);

const fim_compare_totals *fim_compare_get_totals(const fim_comparison *comparison);

/* How many paths the pattern with this index hid. */
uint64_t fim_compare_pattern_hits(const fim_comparison *comparison, size_t index);

/* Accepts NULL. */
void fim_compare_free(fim_comparison *comparison);

#endif
