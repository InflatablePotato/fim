#ifndef FIM_BASELINE_FINDINGS_H
#define FIM_BASELINE_FINDINGS_H

/* What a comparison finds out about each path, spec sections 4.3 and 6.6. */

#include <stdbool.h>
#include <stddef.h>

#include "core/status.h"
#include "fs/fs.h"

typedef enum {
    FIM_RESULT_OK,
    FIM_RESULT_MODIFIED,
    FIM_RESULT_METADATA,
    FIM_RESULT_RENAMED,
    FIM_RESULT_NEW,
    FIM_RESULT_DELETED,
    FIM_RESULT_CHANGING,
    FIM_RESULT_ERROR,
    FIM_RESULT_SKIPPED,
    FIM_RESULT_COUNT
} fim_result;

typedef enum {
    FIM_REASON_NONE,
    FIM_REASON_PLACEHOLDER,
    FIM_REASON_PSEUDO_FS,
    FIM_REASON_EXCLUDED_BY_SCAN,
    FIM_REASON_EXCLUDED_BY_BASELINE,
    FIM_REASON_NOT_CHECKED, /* inside a directory that was not */
    FIM_REASON_NOT_COVERED, /* by the options of one of two baselines */
    FIM_REASON_NO_DIGEST,
    FIM_REASON_NOT_IN_BASELINE,
    FIM_REASON_COUNT
} fim_reason;

typedef struct {
    char **items;
    size_t count;
    size_t capacity;
} fim_text_list;

/* Adds a copy of text. */
fim_status fim_text_list_add(fim_text_list *list, const char *text);
void fim_text_list_free(fim_text_list *list);

typedef struct {
    fim_result result;
    char *path;           /* for a rename, the new one */
    char *old_path;       /* set only for a rename */
    fim_text_list fields; /* what differs: metadata, "content" or "link_target" */
    bool type_differs;
    fim_file_type old_type; /* set only if type_differs, like the next */
    fim_file_type new_type;
    fim_status baseline_error; /* FIM_OK if there is none, like the next */
    fim_status error;
    fim_reason reason;
} fim_finding;

void fim_finding_free(fim_finding *finding);

typedef struct {
    fim_finding *items;
    size_t count;
    size_t capacity;
} fim_findings;

/* Moves *finding to the end of the list, or on failure frees it. */
fim_status fim_findings_add(fim_findings *findings, fim_finding *finding);
void fim_findings_free(fim_findings *findings);

/* Names used in the JSON format. The functions that search return false if there is no such name.
 */
const char *fim_result_name(fim_result result);
bool fim_result_from_name(const char *name, fim_result *result);
const char *fim_reason_name(fim_reason reason); /* NULL for FIM_REASON_NONE */
bool fim_reason_from_name(const char *name, fim_reason *reason);

#endif
