/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_VERIFICATION_CHECKSUM_FILE_H
#define FIM_VERIFICATION_CHECKSUM_FILE_H

/* Expected digests, from the command line or from a file like SHA256SUMS. Spec section 4.4. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto/digest.h"

typedef struct {
    uint64_t line; /* counted from 1 */
    /* NULL if the line is malformed. Otherwise the name as it is in the file, without escapes. */
    char *name;
    /* False if the line is malformed or its checksum does not fit the algorithm. */
    bool is_valid;
    fim_algorithm algorithm;           /* set only if is_valid, like the next */
    char digest[FIM_DIGEST_TEXT_SIZE]; /* "<algorithm>:<lower-case hex>" */
} fim_checksum;

typedef struct {
    fim_checksum *items;
    size_t count;
    size_t capacity;
    size_t valid_count;
} fim_checksums;

/*
 * Parses untrusted text in the formats of coreutils: "<hex>  <name>", "<hex> *<name>" and
 * "<ALGORITHM> (<name>) = <hex>". Each line that is not empty or a comment becomes one item, also
 * if it is not valid. If algorithm is not NULL, only its checksums are valid; otherwise a line that
 * does not name one is SHA-256 or SHA-512, depending on its length.
 *
 * Fails only with FIM_ERR_NO_MEMORY. On success the caller calls fim_checksums_free.
 */
fim_status fim_checksums_parse(const char *data, size_t size, const fim_algorithm *algorithm,
                               fim_checksums *checksums);
void fim_checksums_free(fim_checksums *checksums);

/*
 * The strict form, for a file that is signed. Every line must be valid and have a bare file name,
 * which is the same file on every system: not "." or "..", and without '/', '\\', ':' or NUL. Empty
 * lines, comments and escapes are not allowed.
 *
 * Returns FIM_ERR_BASELINE if a line breaks a rule, with its number in *bad_line, or if there are
 * no lines, with 0. *checksums is then empty.
 */
fim_status fim_checksums_parse_signed(const char *data, size_t size, const fim_algorithm *algorithm,
                                      fim_checksums *checksums, uint64_t *bad_line);

/*
 * Parses "<algorithm>:<hex>" with digits in either case, and writes it as FIM writes digests.
 * Returns false if it is not valid.
 */
bool fim_checksum_from_text(const char *text, fim_algorithm *algorithm,
                            char digest[FIM_DIGEST_TEXT_SIZE]);

#endif
