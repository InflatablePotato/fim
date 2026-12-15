/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_REPORTING_BUFFER_H
#define FIM_REPORTING_BUFFER_H

/*
 * Text that is built in memory, so that the same code can write to standard output or to a file. A
 * failure is remembered, so that only the end has to check for it.
 */

#include <stddef.h>

#include "core/status.h"

typedef struct {
    char *data; /* terminated; NULL if nothing has been added */
    size_t size;
    size_t capacity;
    fim_status status;
} fim_buffer;

#if defined(__GNUC__)
#define FIM_PRINTF(string, first) __attribute__((format(printf, string, first)))
#else
#define FIM_PRINTF(string, first)
#endif

void fim_buffer_add(fim_buffer *buffer, const char *text);
void fim_buffer_format(fim_buffer *buffer, const char *format, ...) FIM_PRINTF(2, 3);

/*
 * Adds an untrusted name, made safe for one line of text. Control characters (including C1) and
 * bytes that are not valid UTF-8 become \xNN, and a backslash becomes \\.
 */
void fim_buffer_add_name(fim_buffer *buffer, const char *name);

void fim_buffer_free(fim_buffer *buffer);

/* Writes the text to standard output, flushes that and frees the buffer. */
fim_status fim_buffer_print(fim_buffer *buffer);

#endif
