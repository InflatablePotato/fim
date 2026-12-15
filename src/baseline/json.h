/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_BASELINE_JSON_H
#define FIM_BASELINE_JSON_H

/* What the JSON formats of section 6 have in common. Everything that is read is untrusted. */

#include <yyjson.h>

#include "baseline/baseline.h"

/* Sets error->message and returns FIM_ERR_BASELINE. */
fim_status fim_json_invalid(fim_baseline_error *error, const char *message);

/* Parses a document. On success the caller calls yyjson_doc_free. */
fim_status fim_json_read(const char *data, size_t size, yyjson_doc **doc,
                         fim_baseline_error *error);

/*
 * Sorts the members of an object into values, in the order of names. A missing member gives NULL.
 * Unknown and duplicate members are errors.
 */
fim_status fim_json_members(yyjson_val *object, const char *const *names, size_t count,
                            yyjson_val **values, fim_baseline_error *error);

/* Returns the string, or NULL if the value is missing, not a string, empty or contains a NUL. */
const char *fim_json_text(yyjson_val *value);

/* Gets an integer from 0 to max. */
bool fim_json_number(yyjson_val *value, uint64_t max, uint64_t *number);

/* Gets one number for each name. All must be there, and at most 16 are possible. */
fim_status fim_json_numbers(yyjson_val *object, const char *const *names, size_t count,
                            uint64_t *numbers, fim_baseline_error *error);

/* Gets a path that was written as text or as base64. Exactly one of the two must be there. */
fim_status fim_json_path(yyjson_val *plain, yyjson_val *base64, bool utf16, char **path);

/* Like fim_json_path, and checks that the version for people says what the real name says. */
fim_status fim_json_shown_path(yyjson_val *plain, yyjson_val *base64, yyjson_val *display,
                               bool utf16, char **path);

/* Gets the name of an alternate data stream, like fim_json_path. */
fim_status fim_json_stream_name(yyjson_val *plain, yyjson_val *base64, bool utf16, char **name);

/* Gets the options of a baseline. On failure fim_baseline_free still has to be called. */
fim_status fim_json_options(yyjson_val *object, bool windows, fim_baseline_options *options,
                            fim_baseline_error *error);

/* The part of a header that a report repeats. */
typedef struct {
    yyjson_val *id;
    yyjson_val *created;
    yyjson_val *platform;
    yyjson_val *root;
    yyjson_val *algorithm;
    yyjson_val *options;
} fim_json_identity_values;

fim_status fim_json_identity(const fim_json_identity_values *values, fim_baseline *baseline,
                             fim_baseline_error *error);

/*
 * yyjson reports a failed allocation from each call that adds a value. The results are collected in
 * one flag instead of checking each line.
 */
typedef struct {
    yyjson_mut_doc *doc;
    bool failed;
} fim_json_writer;

void fim_json_check(fim_json_writer *w, bool added);

/* Starts a document with the members that every format has. *root is freed with it. */
fim_status fim_json_start(fim_json_writer *w, const char *format, yyjson_mut_val **root);

/* For text that is freed before the document is written. Keys are never copied. */
void fim_json_add_copy(fim_json_writer *w, yyjson_mut_val *object, const char *key,
                       const char *text);

/* Writes text as it is if it is valid Unicode, or as base64. display_key may be NULL. */
fim_status fim_json_add_path(fim_json_writer *w, yyjson_mut_val *object, const char *path,
                             bool utf16, const char *key, const char *base64_key,
                             const char *display_key);

void fim_json_add_texts(fim_json_writer *w, yyjson_mut_val *object, const char *key,
                        char *const *texts, size_t count);

/* Adds the member "options". */
void fim_json_add_options(fim_json_writer *w, yyjson_mut_val *root,
                          const fim_baseline_options *options);

/* Adds the member "counts". */
void fim_json_add_counts(fim_json_writer *w, yyjson_mut_val *root,
                         const fim_baseline_counts *counts);

/*
 * Converts the document to text, unless status is already an error, and frees it. The caller frees
 * *text, which is terminated.
 */
fim_status fim_json_finish(fim_json_writer *w, fim_status status, char **text, size_t *size);

#endif
