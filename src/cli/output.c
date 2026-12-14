/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/output.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/baseline.h"
#include "cli/terminal.h"
#include "core/path.h"
#include "fs/fs.h"

static bool is_control(const unsigned char *s, size_t length) {
    if (length == 1) {
        return s[0] < 0x20 || s[0] == 0x7F;
    }
    return length == 2 && s[0] == 0xC2 && s[1] < 0xA0; /* U+0080 to U+009F */
}

fim_status fim_escape_name(const char *name, char **escaped) {
    static const char hex[] = "0123456789ABCDEF";
    *escaped = NULL;

    size_t name_length = strlen(name);
    if (name_length > (SIZE_MAX - 1) / 4) {
        return FIM_ERR_NAME_TOO_LONG;
    }
    char *buffer = malloc(4 * name_length + 1);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }

    const unsigned char *in = (const unsigned char *)name;
    char *out = buffer;
    while (*in != '\0') {
        size_t length = fim_utf8_sequence_length((const char *)in);
        bool escape = length == 0 || is_control(in, length);
        if (length == 0) {
            length = 1;
        }
        if (*in == '\\') {
            *out++ = '\\';
        }
        for (size_t i = 0; i < length; i++) {
            if (escape) {
                *out++ = '\\';
                *out++ = 'x';
                *out++ = hex[in[i] >> 4];
                *out++ = hex[in[i] & 0x0F];
            } else {
                *out++ = (char)in[i];
            }
        }
        in += length;
    }
    *out = '\0';

    *escaped = buffer;
    return FIM_OK;
}

/* The label of a result from spec section 4.3, for those that are not plain errors. */
static const char *status_label(fim_status status) {
    if (fim_status_is_change(status)) {
        return "[CHG] ";
    }
    return fim_status_is_skip(status) ? "[SKIP] " : "";
}

void fim_print_error(const char *name, fim_status status) {
    fim_progress_clear();
    char *escaped;
    if (fim_escape_name(name, &escaped) == FIM_OK) {
        (void)fprintf(stderr, "fim: %s%s: %s\n", status_label(status), escaped,
                      fim_status_message(status));
        free(escaped);
    } else {
        (void)fprintf(stderr, "fim: %s\n", fim_status_message(status));
    }
}

fim_status fim_flush_stdout(void) {
    return fflush(stdout) == 0 && !ferror(stdout) ? FIM_OK : FIM_ERR_IO;
}

fim_status fim_print_bytes(fim_status status, char *text, size_t size) {
    if (status == FIM_OK) {
        (void)fwrite(text, 1, size, stdout); /* the flush finds errors */
        status = fim_flush_stdout();
    }
    free(text);
    return status;
}

fim_status fim_print_exactly(const char *data, size_t size) {
    fim_status status = fim_fs_set_binary_stdout();
    if (status == FIM_OK && size > 0) {
        (void)fwrite(data, 1, size, stdout); /* the flush finds errors */
    }
    return status == FIM_OK ? fim_flush_stdout() : status;
}

const char *fim_operand_error_name(fim_status error) {
    switch (error) {
    case FIM_ERR_IS_DIRECTORY:
        return "IS_DIRECTORY";
    case FIM_ERR_IS_SYMLINK:
        return "IS_SYMLINK";
    case FIM_ERR_SPECIAL_FILE:
        return "SPECIAL_FILE";
    case FIM_ERR_OFFLINE:
        return "CLOUD_PLACEHOLDER";
    case FIM_ERR_PSEUDO_FS:
        return "PSEUDO_FILESYSTEM";
    default:
        return fim_error_name(error);
    }
}

void fim_print_message(const char *name, const char *message) {
    fim_progress_clear();
    char *escaped = NULL;
    if (name != NULL && fim_escape_name(name, &escaped) == FIM_OK) {
        (void)fprintf(stderr, "fim: %s: %s\n", escaped, message);
    } else {
        (void)fprintf(stderr, "fim: %s\n", message);
    }
    free(escaped);
}

fim_status fim_print_text(const char *text) {
    char *escaped;
    fim_status status = fim_escape_name(text, &escaped);
    if (status == FIM_OK) {
        (void)fputs(escaped, stdout);
        free(escaped);
    }
    return status;
}
