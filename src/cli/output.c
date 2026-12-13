#include "cli/output.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static bool is_continuation(unsigned char byte) {
    return (byte & 0xC0) == 0x80;
}

/*
 * Returns the length of the valid UTF-8 sequence at s, or 0 if there is none. Reading ahead is
 * safe because the terminating NUL is never a continuation byte.
 */
static size_t utf8_sequence_length(const unsigned char *s) {
    if (s[0] < 0x80) {
        return 1;
    }
    if (s[0] >= 0xC2 && s[0] <= 0xDF) {
        return is_continuation(s[1]) ? 2 : 0;
    }
    if (s[0] >= 0xE0 && s[0] <= 0xEF) {
        if (!is_continuation(s[1]) || !is_continuation(s[2])) {
            return 0;
        }
        bool overlong = s[0] == 0xE0 && s[1] < 0xA0;
        bool surrogate = s[0] == 0xED && s[1] > 0x9F;
        return overlong || surrogate ? 0 : 3;
    }
    if (s[0] >= 0xF0 && s[0] <= 0xF4) {
        if (!is_continuation(s[1]) || !is_continuation(s[2]) || !is_continuation(s[3])) {
            return 0;
        }
        bool overlong = s[0] == 0xF0 && s[1] < 0x90;
        bool too_large = s[0] == 0xF4 && s[1] > 0x8F;
        return overlong || too_large ? 0 : 4;
    }
    return 0;
}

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
        size_t length = utf8_sequence_length(in);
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
