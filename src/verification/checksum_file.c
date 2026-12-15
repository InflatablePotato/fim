/* SPDX-License-Identifier: Apache-2.0 */
#include "verification/checksum_file.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/path.h"

static size_t count_hex(const char *text, size_t length) {
    size_t i = 0;
    while (i < length &&
           ((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f') ||
            (text[i] >= 'A' && text[i] <= 'F'))) {
        i++;
    }
    return i;
}

/* Writes the digest in FIM's form. Returns false if the hex digits do not fit the algorithm. */
static bool make_digest(fim_algorithm algorithm, const char *hex, size_t length,
                        char digest[FIM_DIGEST_TEXT_SIZE]) {
    const char *name = fim_algorithm_name(algorithm);
    size_t start = strlen(name) + 1;
    if (length >= FIM_DIGEST_TEXT_SIZE - start) {
        return false;
    }
    (void)snprintf(digest, FIM_DIGEST_TEXT_SIZE, "%s:", name);
    for (size_t i = 0; i < length; i++) {
        char c = hex[i];
        digest[start + i] = c >= 'A' && c <= 'F' ? (char)(c - 'A' + 'a') : c;
    }
    digest[start + length] = '\0';
    return fim_digest_text_is_valid(algorithm, digest);
}

bool fim_checksum_from_text(const char *text, fim_algorithm *algorithm,
                            char digest[FIM_DIGEST_TEXT_SIZE]) {
    for (int i = 0; i < FIM_ALG_COUNT; i++) {
        const char *name = fim_algorithm_name((fim_algorithm)i);
        size_t length = strlen(name);
        if (strncmp(text, name, length) == 0 && text[length] == ':') {
            *algorithm = (fim_algorithm)i;
            const char *hex = text + length + 1;
            return make_digest(*algorithm, hex, strlen(hex), digest);
        }
    }
    return false;
}

/* Copies a name. Returns FIM_ERR_USAGE if it is empty, has a NUL or an unknown escape. */
static fim_status copy_name(const char *text, size_t length, bool escaped, char **name) {
    *name = NULL;
    if (length == 0 || memchr(text, '\0', length) != NULL) {
        return FIM_ERR_USAGE;
    }
    char *copy = malloc(length + 1);
    if (copy == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    size_t used = 0;
    for (size_t i = 0; i < length; i++) {
        char c = text[i];
        if (escaped && c == '\\') {
            i++;
            char next = i < length ? text[i] : '\0';
            if (next != '\\' && next != 'n' && next != 'r') {
                free(copy);
                return FIM_ERR_USAGE;
            }
            c = next == 'n' ? '\n' : next == 'r' ? '\r' : '\\';
        }
        copy[used++] = c;
    }
    copy[used] = '\0';
    *name = copy;
    return FIM_OK;
}

typedef struct {
    const char *name;
    size_t name_length;
    const char *hex;
    size_t hex_length;
    bool names_algorithm;
    fim_algorithm algorithm; /* set only if names_algorithm */
    bool is_known;           /* false if the line names an algorithm that FIM does not have */
} line_parts;

/* "<hex>  <name>" or "<hex> *<name>". */
static bool split_plain(const char *line, size_t length, line_parts *parts) {
    size_t digits = count_hex(line, length);
    if (digits == 0 || length - digits < 3 || line[digits] != ' ' ||
        (line[digits + 1] != ' ' && line[digits + 1] != '*')) {
        return false;
    }
    *parts = (line_parts){.name = line + digits + 2,
                          .name_length = length - digits - 2,
                          .hex = line,
                          .hex_length = digits,
                          .is_known = true};
    return true;
}

/* "<ALGORITHM> (<name>) = <hex>". The name can contain anything, so the digits are found first. */
static bool split_tagged(const char *line, size_t length, line_parts *parts) {
    static const char middle[] = ") = ";
    const size_t middle_length = sizeof middle - 1;
    size_t tag = 0;
    while (tag < length && line[tag] != ' ') {
        tag++;
    }
    size_t digits = 0;
    while (digits < length && count_hex(line + length - digits - 1, 1) == 1) {
        digits++;
    }
    if (tag == 0 || digits == 0 || length < tag + 2 + middle_length + digits ||
        memcmp(line + tag, " (", 2) != 0 ||
        memcmp(line + length - digits - middle_length, middle, middle_length) != 0) {
        return false;
    }
    *parts = (line_parts){.name = line + tag + 2,
                          .name_length = length - digits - middle_length - tag - 2,
                          .hex = line + length - digits,
                          .hex_length = digits,
                          .names_algorithm = true};
    for (int i = 0; i < FIM_ALG_COUNT; i++) {
        const char *plain = fim_algorithm_name((fim_algorithm)i);  /* "sha256" */
        const char *label = fim_algorithm_label((fim_algorithm)i); /* "SHA3-256" */
        bool same = strlen(label) == tag && memcmp(line, label, tag) == 0;
        /* Coreutils writes "SHA256", without the hyphen of "SHA-256". */
        bool same_name = strlen(plain) == tag;
        for (size_t j = 0; same_name && j < tag; j++) {
            char c = plain[j];
            same_name = line[j] == (c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c);
        }
        if (same || same_name) {
            parts->algorithm = (fim_algorithm)i;
            parts->is_known = true;
        }
    }
    return true;
}

static bool get_digest(const line_parts *parts, const fim_algorithm *wanted, fim_checksum *item) {
    if (!parts->is_known) {
        return false;
    }
    if (parts->names_algorithm) {
        item->algorithm = parts->algorithm;
    } else if (wanted != NULL) {
        item->algorithm = *wanted;
    } else {
        item->algorithm = parts->hex_length == 128 ? FIM_ALG_SHA512 : FIM_ALG_SHA256;
    }
    return (wanted == NULL || *wanted == item->algorithm) &&
           make_digest(item->algorithm, parts->hex, parts->hex_length, item->digest);
}

static fim_status parse_line(const char *line, size_t length, const fim_algorithm *wanted,
                             fim_checksum *item) {
    bool escaped = line[0] == '\\';
    if (escaped) {
        line++;
        length--;
    }
    line_parts parts;
    if (!split_plain(line, length, &parts) && !split_tagged(line, length, &parts)) {
        return FIM_OK;
    }
    fim_status status = copy_name(parts.name, parts.name_length, escaped, &item->name);
    if (status != FIM_OK) {
        return status == FIM_ERR_USAGE ? FIM_OK : status;
    }
    item->is_valid = get_digest(&parts, wanted, item);
    return FIM_OK;
}

static fim_status add_item(fim_checksums *checksums, fim_checksum *item) {
    if (checksums->count == checksums->capacity) {
        size_t grown = checksums->capacity == 0 ? 16 : checksums->capacity * 2;
        fim_checksum *items = grown > SIZE_MAX / sizeof *items
                                  ? NULL
                                  : realloc(checksums->items, grown * sizeof *items);
        if (items == NULL) {
            free(item->name);
            return FIM_ERR_NO_MEMORY;
        }
        checksums->items = items;
        checksums->capacity = grown;
    }
    checksums->items[checksums->count++] = *item;
    checksums->valid_count += item->is_valid ? 1 : 0;
    return FIM_OK;
}

/* Finds the line at *start, without its end, and moves *start to the next one. */
static const char *next_line(const char *data, size_t size, size_t *start, size_t *length) {
    const char *line = data + *start;
    const char *end = memchr(line, '\n', size - *start);
    *length = end != NULL ? (size_t)(end - line) : size - *start;
    *start += *length + 1;
    if (*length > 0 && line[*length - 1] == '\r') {
        (*length)--;
    }
    return line;
}

fim_status fim_checksums_parse(const char *data, size_t size, const fim_algorithm *algorithm,
                               fim_checksums *checksums) {
    *checksums = (fim_checksums){0};
    uint64_t number = 0;
    size_t start = 0;
    while (start < size) {
        size_t length;
        const char *line = next_line(data, size, &start, &length);
        number++;
        if (length == 0 || line[0] == '#') {
            continue;
        }
        fim_checksum item = {.line = number};
        fim_status status = parse_line(line, length, algorithm, &item);
        if (status == FIM_OK) {
            status = add_item(checksums, &item);
        }
        if (status != FIM_OK) {
            fim_checksums_free(checksums);
            return status;
        }
    }
    return FIM_OK;
}

/*
 * ':' is there for Windows, where "C:name" is in another directory and "name:x" is a stream, and
 * so are device names such as "CON" or "nul.txt", which open a device in any directory. They are
 * refused everywhere, because a signed file can be checked on Windows.
 */
static bool is_bare_name(const char *name) {
    return strcmp(name, ".") != 0 && strcmp(name, "..") != 0 && strpbrk(name, "/\\:") == NULL &&
           !fim_path_has_device_name(name);
}

fim_status fim_checksums_parse_signed(const char *data, size_t size, const fim_algorithm *algorithm,
                                      fim_checksums *checksums, uint64_t *bad_line) {
    *checksums = (fim_checksums){0};
    *bad_line = 0;
    uint64_t number = 0;
    size_t start = 0;
    while (start < size) {
        size_t length;
        const char *line = next_line(data, size, &start, &length);
        fim_checksum item = {.line = ++number};
        fim_status status = FIM_OK;
        if (length > 0 && line[0] != '\\') {
            status = parse_line(line, length, algorithm, &item);
        }
        if (status == FIM_OK && (!item.is_valid || !is_bare_name(item.name))) {
            free(item.name);
            *bad_line = number;
            status = FIM_ERR_BASELINE;
        } else if (status == FIM_OK) {
            status = add_item(checksums, &item);
        }
        if (status != FIM_OK) {
            fim_checksums_free(checksums);
            return status;
        }
    }
    return checksums->count > 0 ? FIM_OK : FIM_ERR_BASELINE;
}

void fim_checksums_free(fim_checksums *checksums) {
    for (size_t i = 0; i < checksums->count; i++) {
        free(checksums->items[i].name);
    }
    free(checksums->items);
    *checksums = (fim_checksums){0};
}
