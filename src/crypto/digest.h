/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CRYPTO_DIGEST_H
#define FIM_CRYPTO_DIGEST_H

#include <stdbool.h>
#include <stddef.h>

#include "core/status.h"

typedef enum { FIM_ALG_SHA256 = 0, FIM_ALG_SHA512, FIM_ALG_SHA3_256, FIM_ALG_COUNT } fim_algorithm;

#define FIM_ALG_DEFAULT FIM_ALG_SHA256

/* Large enough for "<name>:<hex>" plus a terminator, for every algorithm. */
#define FIM_DIGEST_TEXT_SIZE 160

/* Command-line and digest-prefix name, e.g. "sha256". */
const char *fim_algorithm_name(fim_algorithm algorithm);

/* Human-readable name, e.g. "SHA-256". */
const char *fim_algorithm_label(fim_algorithm algorithm);

/* Finds an algorithm by its exact name. Returns FIM_ERR_USAGE if there is none. */
fim_status fim_algorithm_from_name(const char *name, fim_algorithm *algorithm);

/* Tells whether text is exactly what fim_digest_final could write for this algorithm. */
bool fim_digest_text_is_valid(fim_algorithm algorithm, const char *text);

typedef struct fim_digest fim_digest;

/* Starts a streaming digest. On success the caller frees it with fim_digest_free. */
fim_status fim_digest_new(fim_algorithm algorithm, fim_digest **digest);

fim_status fim_digest_update(fim_digest *digest, const void *data, size_t size);

/* Finishes and writes "<name>:<lowercase hex>". The digest can then only be freed. */
fim_status fim_digest_final(fim_digest *digest, char text[FIM_DIGEST_TEXT_SIZE]);

/* Accepts NULL. */
void fim_digest_free(fim_digest *digest);

#endif
