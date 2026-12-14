/* SPDX-License-Identifier: Apache-2.0 */
#include "crypto/random.h"

#include <limits.h>
#include <string.h>

#include <openssl/rand.h>

fim_status fim_random_bytes(void *data, size_t size) {
    if (size > INT_MAX || RAND_bytes(data, (int)size) != 1) {
        return FIM_ERR_CRYPTO;
    }
    return FIM_OK;
}

fim_status fim_random_uuid(char text[FIM_UUID_TEXT_SIZE]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char raw[16];
    fim_status status = fim_random_bytes(raw, sizeof raw);
    if (status != FIM_OK) {
        return status;
    }
    raw[6] = (unsigned char)((raw[6] & 0x0F) | 0x40); /* version 4 */
    raw[8] = (unsigned char)((raw[8] & 0x3F) | 0x80); /* the variant of RFC 9562 */
    size_t pos = 0;
    for (size_t i = 0; i < sizeof raw; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            text[pos++] = '-';
        }
        text[pos++] = hex[raw[i] >> 4];
        text[pos++] = hex[raw[i] & 0x0F];
    }
    text[pos] = '\0';
    return FIM_OK;
}

bool fim_uuid_text_is_valid(const char *text) {
    static const char form[] = "00000000-0000-0000-0000-000000000000";
    if (strlen(text) != sizeof form - 1) {
        return false;
    }
    for (size_t i = 0; i < sizeof form - 1; i++) {
        bool is_hex = (text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f');
        if (form[i] == '-' ? text[i] != '-' : !is_hex) {
            return false;
        }
    }
    return true;
}
