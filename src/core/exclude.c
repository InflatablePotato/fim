#include "core/exclude.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "core/path.h"

typedef struct {
    char *text; /* segments, each NUL-terminated */
    size_t segment_count;
    bool anchored;
    bool directories_only;
} compiled_pattern;

struct fim_exclude {
    compiled_pattern *patterns;
    size_t count;
    bool ignore_case;
};

/*
 * Reads one character and advances. A byte that is not valid UTF-8 counts as one character with a
 * value above every code point.
 */
static uint32_t next_char(const char **text) {
    const unsigned char *s = (const unsigned char *)*text;
    size_t length = fim_utf8_sequence_length(*text);
    *text += length == 0 ? 1 : length;
    switch (length) {
    case 0:
        return 0x110000U + s[0];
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

static bool is_upper(uint32_t c) {
    return c >= 'A' && c <= 'Z';
}

static bool is_lower(uint32_t c) {
    return c >= 'a' && c <= 'z';
}

static uint32_t fold(uint32_t c) {
    return is_upper(c) ? c - 'A' + 'a' : c;
}

/*
 * Reads a possibly escaped literal. Returns false at the end of the text, or if the escaped
 * character is a letter or digit: that has no use in a pattern and usually means a Windows path.
 */
static bool next_literal(const char **text, uint32_t *c) {
    if (**text == '\0') {
        return false;
    }
    *c = next_char(text);
    if (*c != '\\') {
        return true;
    }
    if (**text == '\0') {
        return false;
    }
    *c = next_char(text);
    return !is_upper(*c) && !is_lower(*c) && !(*c >= '0' && *c <= '9');
}

/*
 * Parses the bracket expression after "[" and tests c against it. Returns false if it is
 * malformed. On success *text is after the closing "]".
 */
static bool parse_class(const char **text, uint32_t c, bool ignore_case, bool *matches) {
    bool negated = **text == '!' || **text == '^';
    if (negated) {
        (*text)++;
    }

    bool found = false;
    for (bool first = true; first || **text != ']'; first = false) {
        if ((*text)[0] == '[' && (*text)[1] == ':') {
            return false; /* named classes such as [:alpha:] are not supported */
        }
        uint32_t low;
        if (!next_literal(text, &low)) {
            return false;
        }
        uint32_t high = low;
        if ((*text)[0] == '-' && (*text)[1] != ']') {
            (*text)++;
            if (!next_literal(text, &high) || high < low) {
                return false;
            }
        }
        found = found || (c >= low && c <= high);
        if (ignore_case && (is_upper(c) || is_lower(c))) {
            uint32_t other = c ^ 0x20U;
            found = found || (other >= low && other <= high);
        }
    }
    (*text)++;
    *matches = found != negated;
    return true;
}

static bool is_valid_segment(const char *segment) {
    if (segment[0] == '\0' || strcmp(segment, ".") == 0 || strcmp(segment, "..") == 0) {
        return false; /* could never match */
    }
    while (*segment != '\0') {
        if (*segment == '[') {
            bool unused;
            segment++;
            if (!parse_class(&segment, 0, false, &unused)) {
                return false;
            }
        } else {
            uint32_t unused;
            if (!next_literal(&segment, &unused)) {
                return false;
            }
        }
    }
    return true;
}

/* Matches one character other than "*" from a valid pattern, advancing the pattern. */
static bool match_one(const char **pattern, uint32_t c, bool ignore_case) {
    if (**pattern == '?') {
        (*pattern)++;
        return true;
    }
    bool matches = false;
    if (**pattern == '[') {
        (*pattern)++;
        return parse_class(pattern, c, ignore_case, &matches) && matches;
    }
    uint32_t literal;
    if (!next_literal(pattern, &literal)) {
        return false;
    }
    return literal == c || (ignore_case && fold(literal) == fold(c));
}

/* Matches a segment that ends at name_end. Only the last "*" is ever retried. */
static bool match_segment(const char *pattern, const char *name, const char *name_end,
                          bool ignore_case) {
    const char *retry_pattern = NULL;
    const char *retry_name = NULL;
    while (name < name_end) {
        if (*pattern == '*') {
            retry_pattern = ++pattern;
            retry_name = name;
            continue;
        }
        const char *next_name = name;
        uint32_t c = next_char(&next_name);
        if (*pattern != '\0' && match_one(&pattern, c, ignore_case)) {
            name = next_name;
        } else if (retry_pattern != NULL) {
            (void)next_char(&retry_name);
            pattern = retry_pattern;
            name = retry_name;
        } else {
            return false;
        }
    }
    while (*pattern == '*') {
        pattern++;
    }
    return *pattern == '\0';
}

static const char *segment_end(const char *path) {
    return path + strcspn(path, "/");
}

static const char *next_segment(const char *path) {
    path = segment_end(path);
    return *path == '/' ? path + 1 : path;
}

/* The same algorithm one level up: "**" plays the part of "*", and segments of characters. */
static bool match_anchored(const compiled_pattern *pattern, const char *path, bool ignore_case) {
    const char *segment = pattern->text;
    size_t left = pattern->segment_count;
    const char *retry_segment = NULL;
    size_t retry_left = 0;
    const char *retry_path = NULL;

    while (*path != '\0') {
        if (left > 0 && strcmp(segment, "**") == 0) {
            segment += strlen(segment) + 1;
            if (--left == 0) {
                return true; /* a final "**" matches everything inside, but not the parent */
            }
            retry_segment = segment;
            retry_left = left;
            retry_path = path;
        } else if (left > 0 && match_segment(segment, path, segment_end(path), ignore_case)) {
            segment += strlen(segment) + 1;
            left--;
            path = next_segment(path);
        } else if (retry_segment != NULL) {
            retry_path = next_segment(retry_path);
            segment = retry_segment;
            left = retry_left;
            path = retry_path;
        } else {
            return false;
        }
    }
    return left == 0;
}

static fim_status compile(const char *pattern, compiled_pattern *compiled) {
    *compiled = (compiled_pattern){0};
    if (pattern[0] == '!') {
        return FIM_ERR_USAGE;
    }
    if (pattern[0] == '/') {
        compiled->anchored = true;
        pattern++;
    }
    size_t length = strlen(pattern);
    if (length > 0 && pattern[length - 1] == '/') {
        compiled->directories_only = true;
        length--;
    }
    char *text = malloc(length + 1);
    if (text == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    memcpy(text, pattern, length);
    text[length] = '\0';

    /* Splitting first also makes an escaped "/" or one inside brackets malformed. */
    compiled->segment_count = 1;
    for (size_t i = 0; i < length; i++) {
        if (text[i] == '/') {
            text[i] = '\0';
            compiled->segment_count++;
            compiled->anchored = true;
        }
    }
    const char *segment = text;
    for (size_t i = 0; i < compiled->segment_count; i++) {
        if (!is_valid_segment(segment)) {
            free(text);
            return FIM_ERR_USAGE;
        }
        segment += strlen(segment) + 1;
    }
    compiled->text = text;
    return FIM_OK;
}

fim_status fim_exclude_check(const char *pattern) {
    compiled_pattern compiled;
    fim_status status = compile(pattern, &compiled);
    free(compiled.text);
    return status;
}

fim_status fim_exclude_literal(const char *path, char **pattern) {
    *pattern = NULL;
    size_t length = strlen(path);
    if (length > (SIZE_MAX - 2) / 2) {
        return FIM_ERR_NO_MEMORY;
    }
    char *text = malloc(2 * length + 2);
    if (text == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    char *end = text;
    *end++ = '/';
    for (; *path != '\0'; path++) {
        if (strchr("*?[\\", *path) != NULL) {
            *end++ = '\\';
        }
        *end++ = *path;
    }
    *end = '\0';
    *pattern = text;
    return FIM_OK;
}

fim_status fim_exclude_new(const char *const *patterns, size_t count, bool ignore_case,
                           fim_exclude **exclude) {
    *exclude = NULL;
    fim_exclude *e = calloc(1, sizeof *e);
    if (e == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    e->ignore_case = ignore_case;
    fim_status status = FIM_OK;
    if (count > 0) {
        e->patterns = calloc(count, sizeof *e->patterns);
        if (e->patterns == NULL) {
            status = FIM_ERR_NO_MEMORY;
        }
    }
    while (status == FIM_OK && e->count < count) {
        status = compile(patterns[e->count], &e->patterns[e->count]);
        if (status == FIM_OK) {
            e->count++;
        }
    }
    if (status != FIM_OK) {
        fim_exclude_free(e);
        return status;
    }
    *exclude = e;
    return FIM_OK;
}

bool fim_exclude_matches(const fim_exclude *exclude, const char *path, bool is_directory) {
    if (exclude == NULL) {
        return false;
    }
    const char *slash = strrchr(path, '/');
    const char *name = slash == NULL ? path : slash + 1;
    for (size_t i = 0; i < exclude->count; i++) {
        const compiled_pattern *pattern = &exclude->patterns[i];
        if (pattern->directories_only && !is_directory) {
            continue;
        }
        if (pattern->anchored
                ? match_anchored(pattern, path, exclude->ignore_case)
                : match_segment(pattern->text, name, name + strlen(name), exclude->ignore_case)) {
            return true;
        }
    }
    return false;
}

void fim_exclude_free(fim_exclude *exclude) {
    if (exclude == NULL) {
        return;
    }
    for (size_t i = 0; i < exclude->count; i++) {
        free(exclude->patterns[i].text);
    }
    free(exclude->patterns);
    free(exclude);
}
