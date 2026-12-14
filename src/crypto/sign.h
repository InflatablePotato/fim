/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CRYPTO_SIGN_H
#define FIM_CRYPTO_SIGN_H

/* Ed25519 keys and signatures. Nothing here asks the user for a passphrase. */

#include <stdbool.h>
#include <stddef.h>

#include "core/status.h"
#include "crypto/digest.h"

#define FIM_SIGNATURE_SIZE 64

/* In bytes. Longer ones are refused instead of cut. */
#define FIM_PASSPHRASE_MAX 1024

/* A public key, or a private key with its public half. */
typedef struct fim_key fim_key;

/* On success the caller calls fim_key_free. */
fim_status fim_key_generate(fim_key **key);

/*
 * Reads a public key (SubjectPublicKeyInfo) from PEM. Returns FIM_ERR_KEY if it is anything else,
 * including a private key. On success the caller calls fim_key_free.
 */
fim_status fim_key_read_public(const char *pem, size_t size, fim_key **key);

/* Tells whether PEM text holds an encrypted private key. Nothing else is checked. */
bool fim_key_is_encrypted(const char *pem, size_t size);

/*
 * Reads a private key (PKCS#8) from PEM. The passphrase is used only if the key is encrypted.
 * Returns FIM_ERR_PASSPHRASE if it is wrong, or FIM_ERR_KEY if this is not an Ed25519 key. On
 * success the caller calls fim_key_free.
 */
fim_status fim_key_read_private(const char *pem, size_t size, const char *passphrase,
                                size_t passphrase_size, fim_key **key);

/* Writes PEM. The caller frees *pem with fim_secret_free, or free for a public key. */
fim_status fim_key_write_public(const fim_key *key, char **pem, size_t *size);

/* passphrase is NULL for a key that is not encrypted. */
fim_status fim_key_write_private(const fim_key *key, const char *passphrase, size_t passphrase_size,
                                 char **pem, size_t *size);

/* Writes "sha256:<hex>" of the public half in DER form. */
fim_status fim_key_fingerprint(const fim_key *key, char text[FIM_DIGEST_TEXT_SIZE]);

fim_status fim_key_sign(const fim_key *key, const void *data, size_t size,
                        unsigned char signature[FIM_SIGNATURE_SIZE]);

/* Returns FIM_ERR_SIGNATURE if the signature is not one of this data by this key. */
fim_status fim_key_verify(const fim_key *key, const void *data, size_t size,
                          const unsigned char signature[FIM_SIGNATURE_SIZE]);

/* Accepts NULL. */
void fim_key_free(fim_key *key);

/* Overwrites a secret, in a way that the compiler cannot leave out. */
void fim_secret_clear(void *data, size_t size);

/* The same, and frees it. Accepts NULL. */
void fim_secret_free(void *data, size_t size);

#endif
