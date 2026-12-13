#ifndef FIM_BASELINE_COMPARE_H
#define FIM_BASELINE_COMPARE_H

/*
 * Compares a baseline with the objects that a walk visits, spec sections 4.3 and 7.3. Both are in
 * the same order, so this is one pass through the two lists, and only the baseline is in memory.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "baseline/baseline.h"
#include "core/exclude.h"
#include "core/walk.h"

typedef enum {
    FIM_RESULT_OK,
    FIM_RESULT_MODIFIED,
    FIM_RESULT_METADATA,
    FIM_RESULT_NEW,
    FIM_RESULT_DELETED,
    FIM_RESULT_CHANGING,
    FIM_RESULT_ERROR,
    FIM_RESULT_SKIPPED,
    FIM_RESULT_COUNT
} fim_result;

/* Called for everything except FIM_RESULT_OK. detail can be NULL. Anything but FIM_OK stops. */
typedef fim_status (*fim_result_handler)(void *context, fim_result result, const char *path,
                                         const char *detail);

typedef struct {
    uint64_t results[FIM_RESULT_COUNT];
    uint64_t excluded; /* objects that match the exclusions of the baseline */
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
    fim_result_handler handler;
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
    /* Describes it, like fim_record_object. Not called if it is excluded. */
    fim_status (*record)(void *context, bool read_content, fim_entry *entry);
    void *context;
} fim_compare_object;

fim_status fim_compare_next(fim_comparison *comparison, const fim_compare_object *object);

/* Reports what is left in the baseline, after the last object. */
fim_status fim_compare_finish(fim_comparison *comparison);

const fim_compare_totals *fim_compare_get_totals(const fim_comparison *comparison);

/* How many paths the pattern with this index hid. */
uint64_t fim_compare_pattern_hits(const fim_comparison *comparison, size_t index);

/* Accepts NULL. */
void fim_compare_free(fim_comparison *comparison);

#endif
