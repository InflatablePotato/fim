#include "crypto/base64.h"

#include <limits.h>
#include <stdlib.h>

#include <openssl/evp.h>

fim_status fim_base64_encode(const void *data, size_t size, char **text) {
    *text = NULL;
    if (size > INT_MAX / 4 * 3 - 3) { /* OpenSSL returns the encoded length as an int */
        return FIM_ERR_NAME_TOO_LONG;
    }
    size_t encoded = (size + 2) / 3 * 4;
    unsigned char *buffer = malloc(encoded + 1);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    if (EVP_EncodeBlock(buffer, data, (int)size) != (int)encoded) {
        free(buffer);
        return FIM_ERR_CRYPTO;
    }
    *text = (char *)buffer;
    return FIM_OK;
}
