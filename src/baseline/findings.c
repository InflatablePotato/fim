/* SPDX-License-Identifier: Apache-2.0 */
#include "baseline/findings.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char *const result_names[FIM_RESULT_COUNT] = {
    [FIM_RESULT_OK] = "ok",
    [FIM_RESULT_MODIFIED] = "modified",
    [FIM_RESULT_METADATA] = "metadata",
    [FIM_RESULT_RENAMED] = "renamed",
    [FIM_RESULT_NEW] = "new",
    [FIM_RESULT_DELETED] = "deleted",
    [FIM_RESULT_CHANGING] = "changing",
    [FIM_RESULT_ERROR] = "error",
    [FIM_RESULT_SKIPPED] = "skipped",
};

static const char *const reason_names[FIM_REASON_COUNT] = {
    [FIM_REASON_PLACEHOLDER] = "cloud_placeholder",
    [FIM_REASON_PSEUDO_FS] = "pseudo_filesystem",
    [FIM_REASON_EXCLUDED_BY_SCAN] = "excluded_by_scan",
    [FIM_REASON_EXCLUDED_BY_BASELINE] = "excluded_by_baseline",
    [FIM_REASON_NOT_CHECKED] = "directory_not_checked",
    [FIM_REASON_NOT_COVERED] = "not_covered",
    [FIM_REASON_NO_DIGEST] = "no_baseline_digest",
    [FIM_REASON_NOT_IN_BASELINE] = "not_in_baseline",
};

static const char *const stream_change_names[FIM_STREAM_CHANGE_COUNT] = {
    [FIM_STREAM_ADDED] = "added",
    [FIM_STREAM_REMOVED] = "removed",
    [FIM_STREAM_CHANGED] = "changed",
};

/* Makes room for one more item of the given size. */
static fim_status grow(void **items, size_t count, size_t *capacity, size_t size) {
    if (count < *capacity) {
        return FIM_OK;
    }
    size_t grown = *capacity == 0 ? 8 : *capacity * 2;
    void *result = grown > SIZE_MAX / size ? NULL : realloc(*items, grown * size);
    if (result == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    *items = result;
    *capacity = grown;
    return FIM_OK;
}

static char *copy_text(const char *text) {
    size_t size = strlen(text) + 1;
    char *copy = malloc(size);
    if (copy != NULL) {
        memcpy(copy, text, size);
    }
    return copy;
}

fim_status fim_text_list_add(fim_text_list *list, const char *text) {
    void *items = list->items;
    fim_status status = grow(&items, list->count, &list->capacity, sizeof *list->items);
    list->items = items;
    if (status != FIM_OK) {
        return status;
    }
    char *copy = copy_text(text);
    if (copy == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    list->items[list->count++] = copy;
    return FIM_OK;
}

void fim_text_list_free(fim_text_list *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    free(list->items);
    *list = (fim_text_list){0};
}

fim_status fim_stream_changes_add(fim_stream_changes *changes, const fim_stream_change *change) {
    void *items = changes->items;
    fim_status status = grow(&items, changes->count, &changes->capacity, sizeof *changes->items);
    changes->items = items;
    if (status != FIM_OK) {
        return status;
    }
    fim_stream_change copy = *change;
    copy.name = copy_text(change->name);
    if (copy.name == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    changes->items[changes->count++] = copy;
    return FIM_OK;
}

void fim_stream_changes_free(fim_stream_changes *changes) {
    for (size_t i = 0; i < changes->count; i++) {
        free(changes->items[i].name);
    }
    free(changes->items);
    *changes = (fim_stream_changes){0};
}

void fim_finding_free(fim_finding *finding) {
    free(finding->path);
    free(finding->old_path);
    fim_text_list_free(&finding->fields);
    fim_stream_changes_free(&finding->streams);
    *finding = (fim_finding){0};
}

fim_status fim_findings_add(fim_findings *findings, fim_finding *finding) {
    void *items = findings->items;
    fim_status status = grow(&items, findings->count, &findings->capacity, sizeof *findings->items);
    findings->items = items;
    if (status != FIM_OK) {
        fim_finding_free(finding);
        return status;
    }
    findings->items[findings->count++] = *finding;
    *finding = (fim_finding){0};
    return FIM_OK;
}

void fim_findings_free(fim_findings *findings) {
    for (size_t i = 0; i < findings->count; i++) {
        fim_finding_free(&findings->items[i]);
    }
    free(findings->items);
    *findings = (fim_findings){0};
}

const char *fim_result_name(fim_result result) {
    return result_names[result];
}

bool fim_result_from_name(const char *name, fim_result *result) {
    for (int i = 0; i < FIM_RESULT_COUNT; i++) {
        if (strcmp(result_names[i], name) == 0) {
            *result = (fim_result)i;
            return true;
        }
    }
    return false;
}

const char *fim_stream_change_name(fim_stream_change_kind kind) {
    return stream_change_names[kind];
}

bool fim_stream_change_from_name(const char *name, fim_stream_change_kind *kind) {
    for (int i = 0; i < FIM_STREAM_CHANGE_COUNT; i++) {
        if (strcmp(stream_change_names[i], name) == 0) {
            *kind = (fim_stream_change_kind)i;
            return true;
        }
    }
    return false;
}

const char *fim_reason_name(fim_reason reason) {
    return reason_names[reason];
}

bool fim_reason_from_name(const char *name, fim_reason *reason) {
    for (int i = FIM_REASON_NONE + 1; i < FIM_REASON_COUNT; i++) {
        if (strcmp(reason_names[i], name) == 0) {
            *reason = (fim_reason)i;
            return true;
        }
    }
    return false;
}
