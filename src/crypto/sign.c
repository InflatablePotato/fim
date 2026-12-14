/* SPDX-License-Identifier: Apache-2.0 */
#include "crypto/sign.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include "crypto/random.h"

/* OpenSSL's own default is 2048, far too few for a key that an attacker can copy. */
enum { KDF_ITERATIONS = 600000, KDF_SALT_SIZE = 16 };

struct fim_key {
    EVP_PKEY *pkey;
};

void fim_secret_clear(void *data, size_t size) {
    OPENSSL_cleanse(data, size);
}

void fim_secret_free(void *data, size_t size) {
    if (data != NULL) {
        OPENSSL_cleanse(data, size);
        free(data);
    }
}

/* One decoded PEM block. The data is a secret. */
typedef struct {
    char *label;
    unsigned char *data;
    long size;
} pem_block;

static void free_block(pem_block *block) {
    OPENSSL_free(block->label);
    if (block->data != NULL) {
        OPENSSL_clear_free(block->data, (size_t)block->size);
    }
    *block = (pem_block){0};
}

/*
 * Reads the first block and decodes nothing else. OpenSSL's functions that read a key in one step
 * ask for a passphrase on the terminal themselves, and accept many more kinds of files.
 */
static fim_status read_block(const char *pem, size_t size, pem_block *block) {
    *block = (pem_block){0};
    if (size == 0 || size > INT_MAX) {
        return FIM_ERR_KEY;
    }
    BIO *bio = BIO_new_mem_buf(pem, (int)size);
    if (bio == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    char *header = NULL;
    int result = PEM_read_bio(bio, &block->label, &header, &block->data, &block->size);
    bool plain = result == 1 && (header == NULL || header[0] == '\0');
    OPENSSL_free(header);
    (void)BIO_free(bio);
    ERR_clear_error();
    if (!plain) { /* not PEM, or an old format with its own encryption */
        free_block(block);
        return FIM_ERR_KEY;
    }
    return FIM_OK;
}

/* Takes the key, also on failure. NULL means that it could not be decoded. */
static fim_status wrap(EVP_PKEY *pkey, fim_key **key) {
    ERR_clear_error();
    if (pkey == NULL || EVP_PKEY_is_a(pkey, "ED25519") != 1) {
        EVP_PKEY_free(pkey);
        return FIM_ERR_KEY;
    }
    *key = malloc(sizeof **key);
    if (*key == NULL) {
        EVP_PKEY_free(pkey);
        return FIM_ERR_NO_MEMORY;
    }
    (*key)->pkey = pkey;
    return FIM_OK;
}

fim_status fim_key_generate(fim_key **key) {
    *key = NULL;
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    return pkey == NULL ? FIM_ERR_CRYPTO : wrap(pkey, key);
}

fim_status fim_key_read_public(const char *pem, size_t size, fim_key **key) {
    *key = NULL;
    pem_block block;
    fim_status status = read_block(pem, size, &block);
    if (status != FIM_OK) {
        return status;
    }
    EVP_PKEY *pkey = NULL;
    if (strcmp(block.label, PEM_STRING_PUBLIC) == 0) {
        const unsigned char *end = block.data;
        pkey = d2i_PUBKEY(NULL, &end, block.size);
        if (pkey != NULL && end != block.data + block.size) {
            EVP_PKEY_free(pkey);
            pkey = NULL;
        }
    }
    free_block(&block);
    return wrap(pkey, key);
}

bool fim_key_is_encrypted(const char *pem, size_t size) {
    pem_block block;
    if (read_block(pem, size, &block) != FIM_OK) {
        return false;
    }
    bool encrypted = strcmp(block.label, PEM_STRING_PKCS8) == 0;
    free_block(&block);
    return encrypted;
}

static fim_status decrypt(const pem_block *block, const char *passphrase, size_t size,
                          PKCS8_PRIV_KEY_INFO **info) {
    const unsigned char *end = block->data;
    X509_SIG *encrypted = d2i_X509_SIG(NULL, &end, block->size);
    if (encrypted == NULL || end != block->data + block->size) {
        X509_SIG_free(encrypted);
        return FIM_ERR_KEY;
    }
    if (passphrase != NULL && size <= FIM_PASSPHRASE_MAX) {
        *info = PKCS8_decrypt(encrypted, passphrase, (int)size);
    }
    X509_SIG_free(encrypted);
    return *info == NULL ? FIM_ERR_PASSPHRASE : FIM_OK;
}

fim_status fim_key_read_private(const char *pem, size_t size, const char *passphrase,
                                size_t passphrase_size, fim_key **key) {
    *key = NULL;
    pem_block block;
    fim_status status = read_block(pem, size, &block);
    if (status != FIM_OK) {
        return status;
    }
    PKCS8_PRIV_KEY_INFO *info = NULL;
    if (strcmp(block.label, PEM_STRING_PKCS8) == 0) {
        status = decrypt(&block, passphrase, passphrase_size, &info);
    } else if (strcmp(block.label, PEM_STRING_PKCS8INF) == 0) {
        const unsigned char *end = block.data;
        info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &end, block.size);
        status = info != NULL && end == block.data + block.size ? FIM_OK : FIM_ERR_KEY;
    } else {
        status = FIM_ERR_KEY;
    }
    free_block(&block);
    if (status == FIM_OK) {
        status = wrap(EVP_PKCS82PKEY(info), key);
    }
    PKCS8_PRIV_KEY_INFO_free(info); /* also overwrites the key */
    ERR_clear_error();
    return status;
}

/* Copies what was written to bio, and frees it. A memory BIO overwrites what it frees. */
static fim_status finish_pem(BIO *bio, bool written, char **pem, size_t *size) {
    *pem = NULL;
    *size = 0;
    char *data = NULL;
    long length = written ? BIO_get_mem_data(bio, &data) : 0;
    fim_status status = length > 0 ? FIM_OK : FIM_ERR_CRYPTO;
    if (status == FIM_OK) {
        *pem = malloc((size_t)length);
        if (*pem == NULL) {
            status = FIM_ERR_NO_MEMORY;
        } else {
            memcpy(*pem, data, (size_t)length);
            *size = (size_t)length;
        }
    }
    (void)BIO_free(bio);
    ERR_clear_error();
    return status;
}

fim_status fim_key_write_public(const fim_key *key, char **pem, size_t *size) {
    *pem = NULL;
    BIO *bio = BIO_new(BIO_s_mem());
    return bio == NULL ? FIM_ERR_NO_MEMORY
                       : finish_pem(bio, PEM_write_bio_PUBKEY(bio, key->pkey) == 1, pem, size);
}

static bool write_encrypted(BIO *bio, PKCS8_PRIV_KEY_INFO *info, const char *passphrase,
                            size_t size) {
    unsigned char salt[KDF_SALT_SIZE];
    if (size == 0 || size > FIM_PASSPHRASE_MAX || fim_random_bytes(salt, sizeof salt) != FIM_OK) {
        return false;
    }
    /* -1 selects PBES2, which then uses PBKDF2 with HMAC-SHA256. */
    X509_SIG *encrypted = PKCS8_encrypt(-1, EVP_aes_256_cbc(), passphrase, (int)size, salt,
                                        sizeof salt, KDF_ITERATIONS, info);
    bool written = encrypted != NULL && PEM_write_bio_PKCS8(bio, encrypted) == 1;
    X509_SIG_free(encrypted);
    return written;
}

fim_status fim_key_write_private(const fim_key *key, const char *passphrase, size_t passphrase_size,
                                 char **pem, size_t *size) {
    *pem = NULL;
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(key->pkey);
    BIO *bio = BIO_new(BIO_s_mem());
    if (info == NULL || bio == NULL) {
        PKCS8_PRIV_KEY_INFO_free(info);
        (void)BIO_free(bio);
        ERR_clear_error();
        return FIM_ERR_CRYPTO;
    }
    bool written = passphrase == NULL ? PEM_write_bio_PKCS8_PRIV_KEY_INFO(bio, info) == 1
                                      : write_encrypted(bio, info, passphrase, passphrase_size);
    PKCS8_PRIV_KEY_INFO_free(info);
    return finish_pem(bio, written, pem, size);
}

fim_status fim_key_fingerprint(const fim_key *key, char text[FIM_DIGEST_TEXT_SIZE]) {
    unsigned char *der = NULL;
    int size = i2d_PUBKEY(key->pkey, &der);
    if (size <= 0) {
        ERR_clear_error();
        return FIM_ERR_CRYPTO;
    }
    fim_digest *digest;
    fim_status status = fim_digest_new(FIM_ALG_SHA256, &digest);
    if (status == FIM_OK) {
        status = fim_digest_update(digest, der, (size_t)size);
    }
    if (status == FIM_OK) {
        status = fim_digest_final(digest, text);
    }
    fim_digest_free(digest);
    OPENSSL_free(der);
    return status;
}

fim_status fim_key_sign(const fim_key *key, const void *data, size_t size,
                        unsigned char signature[FIM_SIGNATURE_SIZE]) {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    size_t written = FIM_SIGNATURE_SIZE;
    bool done = context != NULL &&
                EVP_DigestSignInit_ex(context, NULL, NULL, NULL, NULL, key->pkey, NULL) == 1 &&
                EVP_DigestSign(context, signature, &written, data, size) == 1 &&
                written == FIM_SIGNATURE_SIZE;
    EVP_MD_CTX_free(context);
    ERR_clear_error();
    return done ? FIM_OK : FIM_ERR_CRYPTO;
}

fim_status fim_key_verify(const fim_key *key, const void *data, size_t size,
                          const unsigned char signature[FIM_SIGNATURE_SIZE]) {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (context == NULL ||
        EVP_DigestVerifyInit_ex(context, NULL, NULL, NULL, NULL, key->pkey, NULL) != 1) {
        EVP_MD_CTX_free(context);
        ERR_clear_error();
        return FIM_ERR_CRYPTO;
    }
    /* Only 1 is a valid signature. 0 is not, and neither is any error. */
    int result = EVP_DigestVerify(context, signature, FIM_SIGNATURE_SIZE, data, size);
    EVP_MD_CTX_free(context);
    ERR_clear_error();
    return result == 1 ? FIM_OK : FIM_ERR_SIGNATURE;
}

void fim_key_free(fim_key *key) {
    if (key != NULL) {
        EVP_PKEY_free(key->pkey);
        free(key);
    }
}
