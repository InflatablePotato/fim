/* SPDX-License-Identifier: Apache-2.0 */
#include "reporting/buffer.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/output.h"

/* Makes room for more bytes and a terminator. */
static bool reserve(fim_buffer *buffer, size_t more) {
    if (buffer->status != FIM_OK) {
        return false;
    }
    if (more < buffer->capacity - buffer->size) {
        return true;
    }
    if (more >= SIZE_MAX / 2 - buffer->size) {
        buffer->status = FIM_ERR_NO_MEMORY;
        return false;
    }
    size_t grown = 2 * (buffer->size + more + 1);
    char *data = realloc(buffer->data, grown);
    if (data == NULL) {
        buffer->status = FIM_ERR_NO_MEMORY;
        return false;
    }
    buffer->data = data;
    buffer->capacity = grown;
    return true;
}

void fim_buffer_add(fim_buffer *buffer, const char *text) {
    size_t length = strlen(text);
    if (reserve(buffer, length)) {
        memcpy(buffer->data + buffer->size, text, length + 1);
        buffer->size += length;
    }
}

void fim_buffer_format(fim_buffer *buffer, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    va_list again;
    va_copy(again, arguments);
    int length = vsnprintf(NULL, 0, format, arguments);
    va_end(arguments);
    if (length < 0) {
        buffer->status = buffer->status == FIM_OK ? FIM_ERR_IO : buffer->status;
    } else if (reserve(buffer, (size_t)length)) {
        (void)vsnprintf(buffer->data + buffer->size, (size_t)length + 1, format, again);
        buffer->size += (size_t)length;
    }
    va_end(again);
}

void fim_buffer_add_name(fim_buffer *buffer, const char *name) {
    char *escaped;
    fim_status status = fim_escape_name(name, &escaped);
    if (status != FIM_OK) {
        buffer->status = buffer->status == FIM_OK ? status : buffer->status;
        return;
    }
    fim_buffer_add(buffer, escaped);
    free(escaped);
}

void fim_buffer_free(fim_buffer *buffer) {
    free(buffer->data);
    *buffer = (fim_buffer){0};
}

fim_status fim_buffer_print(fim_buffer *buffer) {
    fim_status status = buffer->status;
    if (status == FIM_OK && buffer->size > 0) {
        (void)fwrite(buffer->data, 1, buffer->size, stdout); /* the flush finds errors */
    }
    fim_buffer_free(buffer);
    return status == FIM_OK ? fim_flush_stdout() : status;
}
