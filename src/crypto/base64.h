#ifndef FIM_CRYPTO_BASE64_H
#define FIM_CRYPTO_BASE64_H

#include <stddef.h>

#include "core/status.h"

/* Standard base64 with padding and no line breaks. The caller frees *text. */
fim_status fim_base64_encode(const void *data, size_t size, char **text);

#endif
