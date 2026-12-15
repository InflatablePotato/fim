/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_PATH_H
#define FIM_CORE_PATH_H

/*
 * Path encoding, spec section 6.1.
 *
 * Internally a path is a NUL-terminated byte string. On POSIX it holds the raw bytes of the name.
 * On Windows it holds UTF-8, except that an unpaired surrogate is kept as the three bytes UTF-8
 * would use if surrogates were allowed ("WTF-8"), so that every legal name survives a round trip.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/status.h"

/*
 * Returns the length of the valid UTF-8 sequence at s, or 0 if there is none. s must be
 * NUL-terminated; the terminator itself counts as a sequence of length 1.
 */
size_t fim_utf8_sequence_length(const char *s);

/* Converts a UTF-16 name to the internal form. Rejects NUL units. The caller frees *path. */
fim_status fim_path_from_utf16(const uint16_t *units, size_t count, char **path);

/*
 * Converts the internal form back to UTF-16. *units has a NUL terminator, which *count excludes.
 * The caller frees *units.
 */
fim_status fim_path_to_utf16(const char *path, uint16_t **units, size_t *count);

/* Joins with "/", unless dir is empty or already ends in "/". The caller frees *joined. */
fim_status fim_path_join(const char *dir, const char *name, char **joined);

/* The stored form of a path: either path alone, or path_b64 with path_display. */
typedef struct {
    char *path;
    char *path_b64;
    char *path_display;
} fim_path_text;

/*
 * Encodes a path for storage. A path that is not valid Unicode becomes the base64 of its raw
 * bytes, which are UTF-16LE if utf16 is set (names from Windows). On success, release the result
 * with fim_path_text_free.
 */
fim_status fim_path_encode(const char *path, bool utf16, fim_path_text *text);
void fim_path_text_free(fim_path_text *text);

/*
 * Decodes a path_b64. Returns FIM_ERR_INVALID_PATH if it is not base64, contains a NUL, or is valid
 * Unicode, which would have to be stored as text. The caller frees *path.
 */
fim_status fim_path_decode(const char *base64, bool utf16, char **path);

/* Tells whether a path is valid Unicode, so that it can be stored as text. */
bool fim_path_is_text(const char *path);

/*
 * Checks an untrusted relative path of the given length. Rejects empty and absolute paths, NUL
 * bytes, and empty, "." and ".." segments; for Windows also "\" and ":", which would otherwise
 * separate segments or name a drive or stream. Returns FIM_ERR_INVALID_PATH.
 */
fim_status fim_path_validate(const char *path, size_t length, bool windows);

/*
 * Tells whether a segment of path, separated by "/", "\" or ":", is a name that Windows keeps for a
 * device, also with an extension or with trailing dots or spaces: CON, PRN, AUX, NUL, COM1 to COM9,
 * LPT1 to LPT9 (also with a superscript 1, 2 or 3), CONIN$ and CONOUT$, in any case. Win32 opens
 * the device for such a name, in whatever directory.
 */
bool fim_path_has_device_name(const char *path);

#endif
