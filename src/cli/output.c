#include "cli/output.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "core/path.h"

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
