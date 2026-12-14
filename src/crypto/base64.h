/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CRYPTO_BASE64_H
#define FIM_CRYPTO_BASE64_H

#include <stddef.h>

#include "core/status.h"

/* Standard base64 with padding and no line breaks. The caller frees *text. */
fim_status fim_base64_encode(const void *data, size_t size, char **text);

/*
 * Decodes the form that fim_base64_encode writes, and nothing else, so that every value has one
 * spelling. Returns FIM_ERR_USAGE for other text. The caller frees *data, which has room for one
 * more byte.
 */
fim_status fim_base64_decode(const char *text, unsigned char **data, size_t *size);

#endif
