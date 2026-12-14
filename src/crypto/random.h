/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CRYPTO_RANDOM_H
#define FIM_CRYPTO_RANDOM_H

#include <stdbool.h>
#include <stddef.h>

#include "core/status.h"

/* A version 4 UUID in lowercase, with its terminator. */
#define FIM_UUID_TEXT_SIZE 37

/* Fills data with unpredictable bytes. */
fim_status fim_random_bytes(void *data, size_t size);

fim_status fim_random_uuid(char text[FIM_UUID_TEXT_SIZE]);

/* Tells whether text has the form of a UUID in lower case. */
bool fim_uuid_text_is_valid(const char *text);

#endif
