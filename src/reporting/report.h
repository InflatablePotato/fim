/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_REPORTING_REPORT_H
#define FIM_REPORTING_REPORT_H

/* The result of a scan or of a comparison of two baselines, spec section 6.6. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "baseline/baseline.h"
#include "baseline/compare.h"
#include "baseline/findings.h"
#include "baseline/signature.h"
#include "core/clock.h"

/* A baseline that was compared. Its entries are not used. */
typedef struct {
    char *file; /* as named by the user; NULL if there is no such baseline */
    const fim_baseline *baseline;
    fim_signature_info signature;
    fim_baseline *owned; /* the same if the report was read from a file, otherwise NULL */
} fim_report_source;

typedef struct {
    bool is_diff;
    char *fim_version;
    char *host;
    char started[FIM_TIME_TEXT_SIZE];
    char finished[FIM_TIME_TEXT_SIZE];
    fim_platform platform; /* of the scanned system or the new baseline */
    char *target;          /* NULL if is_diff */
    fim_report_source old;
    fim_report_source new; /* used only if is_diff */

    fim_text_list scan_exclude; /* patterns of this scan only */
    uint64_t *scan_exclude_hits;
    bool scan_exclude_icase;
    fim_text_list scan_xattr_names;

    bool includes_unchanged;
    uint64_t results[FIM_RESULT_COUNT];
    uint64_t excluded;
    bool differences;
    bool incomplete;
    fim_text_list options_differ;  /* names of options, or "algorithm" */
    uint64_t entries_with_streams; /* only on one side, so they were not compared */

    bool other_platform; /* warnings */
    bool other_target;
    bool different_algorithms;
    fim_similar_pair *similar;
    size_t similar_count;

    int exit_code;
    fim_findings findings;
} fim_report;

/*
 * Fills in version, host, time and the file of the old baseline. Afterwards the caller sets what
 * else is known. fim_report_free has to be called even if this fails.
 */
fim_status fim_report_start(fim_report *report, const char *file,
                            const fim_signature_info *signature, const fim_baseline *baseline);

/* Moves the results out of a finished comparison and sets the exit code. */
fim_status fim_report_finish(fim_report *report, fim_comparison *comparison);

/* The exit code that these conditions require, spec section 7.3. */
int fim_report_exit_code(bool differences, bool incomplete);

void fim_report_free(fim_report *report);

/* Converts to JSON. with_unchanged also lists entries that are OK. The caller frees *text. */
fim_status fim_report_write(const fim_report *report, bool with_unchanged, char **text,
                            size_t *size);

#define FIM_REPORT_FORMAT "fim-report"

/* Tells whether data says that it is a report. Nothing else is checked. */
fim_status fim_report_recognise(const char *data, size_t size, bool *is_report);

/*
 * Parses untrusted JSON and checks every field. Returns FIM_ERR_BASELINE with *error filled in, or
 * FIM_ERR_NO_MEMORY. On success the caller calls fim_report_free.
 */
fim_status fim_report_parse(const char *data, size_t size, fim_report *report,
                            fim_baseline_error *error);

/* Names that the format uses, shared by the writer and the parser. */
extern const char *const fim_report_count_names[FIM_RESULT_COUNT]; /* by fim_result */
extern const char *const fim_signature_names[3];                   /* by fim_signature_state */
extern const char *const fim_similarity_names[];                   /* by fim_similarity */

#endif
