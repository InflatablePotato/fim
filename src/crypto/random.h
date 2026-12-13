#ifndef FIM_CRYPTO_RANDOM_H
#define FIM_CRYPTO_RANDOM_H

#include <stddef.h>

#include "core/status.h"

/* A version 4 UUID in lowercase, with its terminator. */
#define FIM_UUID_TEXT_SIZE 37

/* Fills data with unpredictable bytes. */
fim_status fim_random_bytes(void *data, size_t size);

fim_status fim_random_uuid(char text[FIM_UUID_TEXT_SIZE]);

#endif
