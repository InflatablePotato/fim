/* SPDX-License-Identifier: Apache-2.0 */
#include "core/path.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/base64.h"

static bool is_continuation(unsigned char byte) {
    return (byte & 0xC0) == 0x80;
}

/* Reading ahead is safe because the terminating NUL is never a continuation byte. */
static size_t sequence_length(const unsigned char *s, bool allow_surrogates) {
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
        return overlong || (surrogate && !allow_surrogates) ? 0 : 3;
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

size_t fim_utf8_sequence_length(const char *s) {
    return sequence_length((const unsigned char *)s, false);
}

static bool is_high_surrogate(uint32_t code) {
    return code >= 0xD800 && code <= 0xDBFF;
}

static bool is_low_surrogate(uint32_t code) {
    return code >= 0xDC00 && code <= 0xDFFF;
}

fim_status fim_path_from_utf16(const uint16_t *units, size_t count, char **path) {
    *path = NULL;
    if (count > (SIZE_MAX - 1) / 3) {
        return FIM_ERR_NAME_TOO_LONG;
    }
    /* A unit needs at most three bytes; a surrogate pair needs four. */
    unsigned char *buffer = malloc(3 * count + 1);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }

    unsigned char *out = buffer;
    for (size_t i = 0; i < count; i++) {
        uint32_t code = units[i];
        if (code == 0) {
            free(buffer);
            return FIM_ERR_NAME_ENCODING;
        }
        if (is_high_surrogate(code) && i + 1 < count && is_low_surrogate(units[i + 1])) {
            i++;
            code = 0x10000 + ((code - 0xD800) << 10) + (units[i] - 0xDC00U);
        }
        if (code < 0x80) {
            *out++ = (unsigned char)code;
        } else if (code < 0x800) {
            *out++ = (unsigned char)(0xC0 | (code >> 6));
            *out++ = (unsigned char)(0x80 | (code & 0x3F));
        } else if (code < 0x10000) {
            *out++ = (unsigned char)(0xE0 | (code >> 12));
            *out++ = (unsigned char)(0x80 | ((code >> 6) & 0x3F));
            *out++ = (unsigned char)(0x80 | (code & 0x3F));
        } else {
            *out++ = (unsigned char)(0xF0 | (code >> 18));
            *out++ = (unsigned char)(0x80 | ((code >> 12) & 0x3F));
            *out++ = (unsigned char)(0x80 | ((code >> 6) & 0x3F));
            *out++ = (unsigned char)(0x80 | (code & 0x3F));
        }
    }
    *out = '\0';
    *path = (char *)buffer;
    return FIM_OK;
}

static uint32_t decode_sequence(const unsigned char *s, size_t length) {
    switch (length) {
    case 1:
        return s[0];
    case 2:
        return ((s[0] & 0x1FU) << 6) | (s[1] & 0x3FU);
    case 3:
        return ((s[0] & 0x0FU) << 12) | ((s[1] & 0x3FU) << 6) | (s[2] & 0x3FU);
    default:
        return ((s[0] & 0x07U) << 18) | ((s[1] & 0x3FU) << 12) | ((s[2] & 0x3FU) << 6) |
               (s[3] & 0x3FU);
    }
}

fim_status fim_path_to_utf16(const char *path, uint16_t **units, size_t *count) {
    *units = NULL;
    *count = 0;

    /* Never more units than bytes. */
    uint16_t *buffer = calloc(strlen(path) + 1, sizeof *buffer);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }

    const unsigned char *in = (const unsigned char *)path;
    size_t used = 0;
    while (*in != '\0') {
        size_t length = sequence_length(in, true);
        uint32_t code = length == 0 ? 0 : decode_sequence(in, length);
        /* A surrogate pair must be one four-byte sequence, or two byte strings would name the
         * same file. */
        bool split_pair = is_low_surrogate(code) && used > 0 && is_high_surrogate(buffer[used - 1]);
        if (length == 0 || split_pair) {
            free(buffer);
            return FIM_ERR_NAME_ENCODING;
        }
        if (code >= 0x10000) {
            buffer[used++] = (uint16_t)(0xD800 + ((code - 0x10000) >> 10));
            buffer[used++] = (uint16_t)(0xDC00 + ((code - 0x10000) & 0x3FF));
        } else {
            buffer[used++] = (uint16_t)code;
        }
        in += length;
    }
    *units = buffer;
    *count = used;
    return FIM_OK;
}

fim_status fim_path_join(const char *dir, const char *name, char **joined) {
    *joined = NULL;
    size_t dir_length = strlen(dir);
    size_t name_length = strlen(name);
    if (dir_length > SIZE_MAX - 2 - name_length) {
        return FIM_ERR_NAME_TOO_LONG;
    }
    char *buffer = malloc(dir_length + name_length + 2);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    memcpy(buffer, dir, dir_length);
    if (dir_length > 0 && dir[dir_length - 1] != '/') {
        buffer[dir_length++] = '/';
    }
    memcpy(buffer + dir_length, name, name_length + 1);
    *joined = buffer;
    return FIM_OK;
}

static bool is_valid_utf8(const char *s) {
    while (*s != '\0') {
        size_t length = fim_utf8_sequence_length(s);
        if (length == 0) {
            return false;
        }
        s += length;
    }
    return true;
}

static fim_status copy_text(const char *text, char **copy) {
    size_t size = strlen(text) + 1;
    *copy = malloc(size);
    if (*copy == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    memcpy(*copy, text, size);
    return FIM_OK;
}

/* Replaces each invalid byte (or, for names from Windows, each surrogate) with U+FFFD. */
static fim_status make_display(const char *path, bool utf16, char **display) {
    size_t length = strlen(path);
    if (length > (SIZE_MAX - 1) / 3) {
        return FIM_ERR_NAME_TOO_LONG;
    }
    char *buffer = malloc(3 * length + 1);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    char *out = buffer;
    while (*path != '\0') {
        size_t valid = fim_utf8_sequence_length(path);
        if (valid > 0) {
            memcpy(out, path, valid);
            out += valid;
            path += valid;
        } else {
            memcpy(out, "\xEF\xBF\xBD", 3);
            out += 3;
            size_t surrogate = utf16 ? sequence_length((const unsigned char *)path, true) : 0;
            path += surrogate > 0 ? surrogate : 1;
        }
    }
    *out = '\0';
    *display = buffer;
    return FIM_OK;
}

static fim_status encode_raw(const char *path, bool utf16, char **base64) {
    if (!utf16) {
        return fim_base64_encode(path, strlen(path), base64);
    }

    uint16_t *units;
    size_t count;
    fim_status status = fim_path_to_utf16(path, &units, &count);
    if (status != FIM_OK) {
        return status;
    }
    unsigned char *bytes = calloc(count + 1, 2);
    if (bytes == NULL) {
        status = FIM_ERR_NO_MEMORY;
    } else {
        for (size_t i = 0; i < count; i++) {
            bytes[2 * i] = (unsigned char)(units[i] & 0xFF);
            bytes[2 * i + 1] = (unsigned char)(units[i] >> 8);
        }
        status = fim_base64_encode(bytes, 2 * count, base64);
    }
    free(bytes);
    free(units);
    return status;
}

fim_status fim_path_encode(const char *path, bool utf16, fim_path_text *text) {
    *text = (fim_path_text){0};
    if (is_valid_utf8(path)) {
        return copy_text(path, &text->path);
    }
    fim_status status = encode_raw(path, utf16, &text->path_b64);
    if (status == FIM_OK) {
        status = make_display(path, utf16, &text->path_display);
    }
    if (status != FIM_OK) {
        fim_path_text_free(text);
    }
    return status;
}

static fim_status decode_utf16(const unsigned char *bytes, size_t size, char **path) {
    if (size % 2 != 0) {
        return FIM_ERR_INVALID_PATH;
    }
    uint16_t *units = calloc(size / 2 + 1, sizeof *units);
    if (units == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    for (size_t i = 0; i < size / 2; i++) {
        units[i] = (uint16_t)(bytes[2 * i] | (bytes[2 * i + 1] << 8));
    }
    fim_status status = fim_path_from_utf16(units, size / 2, path);
    free(units);
    return status == FIM_ERR_NAME_ENCODING ? FIM_ERR_INVALID_PATH : status;
}

fim_status fim_path_decode(const char *base64, bool utf16, char **path) {
    *path = NULL;
    unsigned char *bytes;
    size_t size;
    fim_status status = fim_base64_decode(base64, &bytes, &size);
    if (status != FIM_OK) {
        return status == FIM_ERR_USAGE ? FIM_ERR_INVALID_PATH : status;
    }
    char *decoded = NULL;
    if (utf16) {
        status = decode_utf16(bytes, size, &decoded);
        free(bytes);
    } else {
        bytes[size] = '\0'; /* the decoder leaves room for it */
        decoded = (char *)bytes;
        status = strlen(decoded) == size ? FIM_OK : FIM_ERR_INVALID_PATH;
    }
    if (status == FIM_OK && is_valid_utf8(decoded)) {
        status = FIM_ERR_INVALID_PATH;
    }
    if (status != FIM_OK) {
        free(decoded);
        return status;
    }
    *path = decoded;
    return FIM_OK;
}

bool fim_path_is_text(const char *path) {
    return is_valid_utf8(path);
}

void fim_path_text_free(fim_path_text *text) {
    free(text->path);
    free(text->path_b64);
    free(text->path_display);
    *text = (fim_path_text){0};
}

static bool is_valid_segment(const char *segment, size_t length) {
    return !(length == 0 || (length == 1 && segment[0] == '.') ||
             (length == 2 && segment[0] == '.' && segment[1] == '.'));
}

fim_status fim_path_validate(const char *path, size_t length, bool windows) {
    size_t start = 0;
    /* An absolute path starts with an empty segment, and an empty path is one. */
    for (size_t i = 0; i <= length; i++) {
        if (i == length || path[i] == '/') {
            if (!is_valid_segment(path + start, i - start)) {
                return FIM_ERR_INVALID_PATH;
            }
            start = i + 1;
        } else if (path[i] == '\0' || (windows && (path[i] == '\\' || path[i] == ':'))) {
            return FIM_ERR_INVALID_PATH;
        }
    }
    return FIM_OK;
}

static bool equals_ignoring_case(const char *text, size_t length, const char *upper) {
    for (size_t i = 0; i < length; i++) {
        char c = text[i];
        if (c >= 'a' && c <= 'z') {
            c = (char)(c - 'a' + 'A');
        }
        if (upper[i] == '\0' || c != upper[i]) {
            return false;
        }
    }
    return upper[length] == '\0';
}

/* "1" to "9", or a superscript 1, 2 or 3 in UTF-8. */
static bool is_port_number(const char *text, size_t length) {
    if (length == 1) {
        return text[0] >= '1' && text[0] <= '9';
    }
    return length == 2 && (unsigned char)text[0] == 0xC2 &&
           ((unsigned char)text[1] == 0xB9 || (unsigned char)text[1] == 0xB2 ||
            (unsigned char)text[1] == 0xB3);
}

static bool is_device_segment(const char *segment, size_t length) {
    /* Windows ignores everything from the first dot, and spaces before it. */
    size_t end = 0;
    while (end < length && segment[end] != '.') {
        end++;
    }
    while (end > 0 && segment[end - 1] == ' ') {
        end--;
    }
    static const char *const names[] = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (equals_ignoring_case(segment, end, names[i])) {
            return true;
        }
    }
    return end > 3 &&
           (equals_ignoring_case(segment, 3, "COM") || equals_ignoring_case(segment, 3, "LPT")) &&
           is_port_number(segment + 3, end - 3);
}

bool fim_path_has_device_name(const char *path) {
    size_t start = 0;
    for (size_t i = 0;; i++) {
        char c = path[i];
        if (c == '\0' || c == '/' || c == '\\' || c == ':') {
            if (is_device_segment(path + start, i - start)) {
                return true;
            }
            if (c == '\0') {
                return false;
            }
            start = i + 1;
        }
    }
}
