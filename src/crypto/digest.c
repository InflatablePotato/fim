/* SPDX-License-Identifier: Apache-2.0 */
#include "crypto/digest.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

typedef struct {
    const char *name;
    const char *label;
    const char *openssl_name;
    size_t size; /* in bytes */
} algorithm_info;

static const algorithm_info algorithms[FIM_ALG_COUNT] = {
    [FIM_ALG_SHA256] = {"sha256", "SHA-256", "SHA2-256", 32},
    [FIM_ALG_SHA512] = {"sha512", "SHA-512", "SHA2-512", 64},
    [FIM_ALG_SHA3_256] = {"sha3-256", "SHA3-256", "SHA3-256", 32},
};

struct fim_digest {
    fim_algorithm algorithm;
    EVP_MD *md;
    EVP_MD_CTX *ctx;
};

const char *fim_algorithm_name(fim_algorithm algorithm) {
    return algorithms[algorithm].name;
}

const char *fim_algorithm_label(fim_algorithm algorithm) {
    return algorithms[algorithm].label;
}

fim_status fim_algorithm_from_name(const char *name, fim_algorithm *algorithm) {
    for (int i = 0; i < FIM_ALG_COUNT; i++) {
        if (strcmp(name, algorithms[i].name) == 0) {
            *algorithm = (fim_algorithm)i;
            return FIM_OK;
        }
    }
    return FIM_ERR_USAGE;
}

bool fim_digest_text_is_valid(fim_algorithm algorithm, const char *text) {
    const algorithm_info *info = &algorithms[algorithm];
    size_t name_length = strlen(info->name);
    if (strncmp(text, info->name, name_length) != 0 || text[name_length] != ':') {
        return false;
    }
    const char *hex = text + name_length + 1;
    return strlen(hex) == 2 * info->size && strspn(hex, "0123456789abcdef") == 2 * info->size;
}

fim_status fim_digest_new(fim_algorithm algorithm, fim_digest **digest) {
    *digest = NULL;

    fim_digest *d = calloc(1, sizeof *d);
    if (d == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    d->algorithm = algorithm;
    d->md = EVP_MD_fetch(NULL, algorithms[algorithm].openssl_name, NULL);
    d->ctx = EVP_MD_CTX_new();
    if (d->md == NULL || d->ctx == NULL || EVP_DigestInit_ex2(d->ctx, d->md, NULL) != 1) {
        fim_digest_free(d);
        return FIM_ERR_CRYPTO;
    }

    *digest = d;
    return FIM_OK;
}

fim_status fim_digest_update(fim_digest *digest, const void *data, size_t size) {
    return EVP_DigestUpdate(digest->ctx, data, size) == 1 ? FIM_OK : FIM_ERR_CRYPTO;
}

fim_status fim_digest_final(fim_digest *digest, char text[FIM_DIGEST_TEXT_SIZE]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char raw[EVP_MAX_MD_SIZE];
    unsigned int raw_size = 0;

    if (EVP_DigestFinal_ex(digest->ctx, raw, &raw_size) != 1) {
        return FIM_ERR_CRYPTO;
    }

    const char *name = algorithms[digest->algorithm].name;
    size_t pos = strlen(name);
    if (pos + 1 + 2 * (size_t)raw_size + 1 > FIM_DIGEST_TEXT_SIZE) {
        return FIM_ERR_CRYPTO;
    }
    memcpy(text, name, pos);
    text[pos++] = ':';
    for (unsigned int i = 0; i < raw_size; i++) {
        text[pos++] = hex[raw[i] >> 4];
        text[pos++] = hex[raw[i] & 0x0F];
    }
    text[pos] = '\0';
    return FIM_OK;
}

void fim_digest_free(fim_digest *digest) {
    if (digest == NULL) {
        return;
    }
    EVP_MD_CTX_free(digest->ctx);
    EVP_MD_free(digest->md);
    free(digest);
}
