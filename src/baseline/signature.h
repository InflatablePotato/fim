/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_BASELINE_SIGNATURE_H
#define FIM_BASELINE_SIGNATURE_H

/* The detached signature of a baseline, spec section 6.5. */

#include "baseline/baseline.h"
#include "crypto/sign.h"

typedef struct {
    char key_fingerprint[FIM_DIGEST_TEXT_SIZE]; /* a claim: it is not covered by the signature */
    unsigned char signature[FIM_SIGNATURE_SIZE];
} fim_signature;

/*
 * Parses untrusted JSON and checks every field. Returns FIM_ERR_BASELINE with *error filled in, or
 * FIM_ERR_NO_MEMORY. This says nothing about whether the signature is valid.
 */
fim_status fim_signature_parse(const char *data, size_t size, fim_signature *signature,
                               fim_baseline_error *error);

/* Converts to JSON. The caller frees *text. */
fim_status fim_signature_write(const fim_signature *signature, char **text, size_t *size);

/* What is known about the signature of a baseline. */
typedef enum {
    FIM_SIGNATURE_NOT_CHECKED,
    FIM_SIGNATURE_NONE,
    FIM_SIGNATURE_VALID
} fim_signature_state;

typedef struct {
    fim_signature_state state;
    char key_fingerprint[FIM_DIGEST_TEXT_SIZE]; /* of the key that was used, if it is valid */
} fim_signature_info;

#endif
