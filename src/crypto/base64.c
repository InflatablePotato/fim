/* SPDX-License-Identifier: Apache-2.0 */
#include "crypto/base64.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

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

fim_status fim_base64_decode(const char *text, unsigned char **data, size_t *size) {
    *data = NULL;
    *size = 0;
    size_t length = strlen(text);
    if (length % 4 != 0 || length > INT_MAX) {
        return FIM_ERR_USAGE;
    }
    size_t padding = 0;
    while (padding < 2 && padding < length && text[length - 1 - padding] == '=') {
        padding++;
    }
    size_t decoded = length / 4 * 3;
    unsigned char *buffer = malloc(decoded + 1);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    if (length > 0 &&
        EVP_DecodeBlock(buffer, (const unsigned char *)text, (int)length) != (int)decoded) {
        free(buffer);
        return FIM_ERR_USAGE;
    }
    decoded -= padding;

    /* OpenSSL ignores surrounding spaces and stray bits. Encoding again finds those. */
    char *canonical;
    fim_status status = fim_base64_encode(buffer, decoded, &canonical);
    if (status == FIM_OK && strcmp(canonical, text) != 0) {
        status = FIM_ERR_USAGE;
    }
    free(canonical);
    if (status != FIM_OK) {
        free(buffer);
        return status;
    }
    *data = buffer;
    *size = decoded;
    return FIM_OK;
}
