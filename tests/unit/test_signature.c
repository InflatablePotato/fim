/* SPDX-License-Identifier: Apache-2.0 */
/* Keys, signatures and the signature file. The vectors are those of RFC 8032, section 7.1. */
#include "baseline/signature.h"
#include "crypto/base64.h"
#include "test.h"

#include <stdio.h>
#include <stdlib.h>

static const struct {
    const char *private_key; /* PKCS#8 in DER, as base64 */
    const char *public_key;  /* SubjectPublicKeyInfo in DER, as base64 */
    const char *message;
    size_t size;
    const char *signature;
} vectors[] = {
    {"MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g",
     "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=", "", 0,
     "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw=="},
    {"MC4CAQAwBQYDK2VwBCIEIEzNCJso/5banbbDRuwRTg9bijGfNaumJNqM9u1PuKb7",
     "MCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=", "\x72", 1,
     "kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadoIWsHkPhWZbkWPNhPQ8R2MOHsurrQwKu6wDSkWErsMAA=="},
    {"MC4CAQAwBQYDK2VwBCIEIMWqjfQ/n4N77bdELzHct7Fm04U1B28JS4XOOi4LRFj3",
     "MCowBQYDK2VwAyEA/FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU=", "\xAF\x82", 2,
     "YpHWV97sJAJIJ+acOr4BowzlSKKEdDpEXjaA19taw6wY/5tTjRbykK5n92CYTcZZSnwV6XFu0o3AJ77O6h7ECg=="},
};

/* A key made only for this test, which protects nothing (.gitleaks.toml allows it). */
static const char x25519_private[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MC4CAQAwBQYDK2VuBCIEIMB73bNJSXxeXhVhKcrVE4fBFZaKDpdThyhBFroL0LJn\n"
    "-----END PRIVATE KEY-----\n";
static const char x25519_public[] = "-----BEGIN PUBLIC KEY-----\n"
                                    "MCowBQYDK2VuAyEAYVl9s8E2lwz9HdqwpmeuLG+7e5UgBtVeyzY4iwGSgn4=\n"
                                    "-----END PUBLIC KEY-----\n";
static const char rsa_public[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCggzBxJ68n0RGCK0MO81J6NRzs\n"
    "694vfHHZcJ4OkZROEruaoYAHszET1eSEP0QJLImmKQ9TnmGTn6U1AUMudpIBFvRm\n"
    "ZJsM11Lpqa/JMOQ05R9eRofektfmCR/XB6hvpbOE2lJuYlNgS42mIy/W94MIr8Vg\n"
    "x89WWR9dPQFR/nwI2QIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

static char pem_text[512];

static const char *pem(const char *label, const char *data) {
    (void)snprintf(pem_text, sizeof pem_text, "-----BEGIN %s-----\n%s\n-----END %s-----\n", label,
                   data, label);
    return pem_text;
}

static fim_status read_public(const char *text, fim_key **key) {
    return fim_key_read_public(text, strlen(text), key);
}

static fim_status read_private(const char *text, const char *passphrase, fim_key **key) {
    return fim_key_read_private(text, strlen(text), passphrase,
                                passphrase == NULL ? 0 : strlen(passphrase), key);
}

static void test_vectors(void) {
    for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        fim_key *private_key;
        fim_key *public_key;
        CHECK(read_private(pem("PRIVATE KEY", vectors[i].private_key), NULL, &private_key) ==
              FIM_OK);
        CHECK(read_public(pem("PUBLIC KEY", vectors[i].public_key), &public_key) == FIM_OK);
        unsigned char signature[FIM_SIGNATURE_SIZE];
        CHECK(fim_key_sign(private_key, vectors[i].message, vectors[i].size, signature) == FIM_OK);
        char *text;
        CHECK(fim_base64_encode(signature, sizeof signature, &text) == FIM_OK);
        CHECK_STR(text, vectors[i].signature);
        free(text);
        CHECK(fim_key_verify(public_key, vectors[i].message, vectors[i].size, signature) == FIM_OK);

        /* Any other bit, message or key is refused. */
        for (size_t bit = 0; bit < 8 * sizeof signature; bit++) {
            signature[bit / 8] ^= (unsigned char)(1U << bit % 8);
            CHECK(fim_key_verify(public_key, vectors[i].message, vectors[i].size, signature) ==
                  FIM_ERR_SIGNATURE);
            signature[bit / 8] ^= (unsigned char)(1U << bit % 8);
        }
        CHECK(fim_key_verify(public_key, "other", 5, signature) == FIM_ERR_SIGNATURE);
        fim_key *other;
        CHECK(fim_key_generate(&other) == FIM_OK);
        CHECK(fim_key_verify(other, vectors[i].message, vectors[i].size, signature) ==
              FIM_ERR_SIGNATURE);
        fim_key_free(other);

        char a[FIM_DIGEST_TEXT_SIZE];
        char b[FIM_DIGEST_TEXT_SIZE];
        CHECK(fim_key_fingerprint(private_key, a) == FIM_OK);
        CHECK(fim_key_fingerprint(public_key, b) == FIM_OK);
        CHECK_STR(a, b);
        fim_key_free(private_key);
        fim_key_free(public_key);
    }
}

static void test_encrypted_key(void) {
    fim_key *key;
    fim_key *again;
    char *text;
    size_t size;
    CHECK(fim_key_generate(&key) == FIM_OK);
    CHECK(fim_key_write_private(key, "correct horse", 13, &text, &size) == FIM_OK);
    CHECK(size > 0 && fim_key_is_encrypted(text, size));
    CHECK(fim_key_read_private(text, size, "correct horse", 13, &again) == FIM_OK);
    unsigned char signature[FIM_SIGNATURE_SIZE];
    CHECK(fim_key_sign(again, "x", 1, signature) == FIM_OK);
    CHECK(fim_key_verify(key, "x", 1, signature) == FIM_OK);
    fim_key_free(again);
    CHECK(fim_key_read_private(text, size, "correct horsf", 13, &again) == FIM_ERR_PASSPHRASE);
    CHECK(again == NULL);
    CHECK(fim_key_read_private(text, size, NULL, 0, &again) == FIM_ERR_PASSPHRASE);
    CHECK(fim_key_read_public(text, size, &again) == FIM_ERR_KEY);
    CHECK(fim_key_read_private(text, size / 2, "correct horse", 13, &again) == FIM_ERR_KEY);
    fim_secret_free(text, size);

    /* An empty passphrase would look like protection. */
    CHECK(fim_key_write_private(key, "", 0, &text, &size) == FIM_ERR_CRYPTO && text == NULL);

    CHECK(fim_key_write_private(key, NULL, 0, &text, &size) == FIM_OK);
    CHECK(!fim_key_is_encrypted(text, size));
    CHECK(fim_key_read_private(text, size, NULL, 0, &again) == FIM_OK);
    fim_key_free(again);
    fim_secret_free(text, size);

    CHECK(fim_key_write_public(key, &text, &size) == FIM_OK);
    CHECK(fim_key_read_public(text, size, &again) == FIM_OK);
    fim_key_free(again);
    CHECK(fim_key_read_private(text, size, NULL, 0, &again) == FIM_ERR_KEY);
    free(text);
    fim_key_free(key);
}

static void test_other_keys(void) {
    fim_key *key;
    CHECK(read_public("", &key) == FIM_ERR_KEY && key == NULL);
    CHECK(read_public("not PEM", &key) == FIM_ERR_KEY);
    CHECK(read_public(rsa_public, &key) == FIM_ERR_KEY && key == NULL);
    CHECK(read_public(x25519_public, &key) == FIM_ERR_KEY);
    CHECK(read_private(x25519_private, NULL, &key) == FIM_ERR_KEY);
    CHECK(read_public(pem("PUBLIC KEY", vectors[0].private_key), &key) == FIM_ERR_KEY);
    CHECK(read_public(pem("CERTIFICATE", vectors[0].public_key), &key) == FIM_ERR_KEY);
    CHECK(read_private(pem("EC PRIVATE KEY", vectors[0].private_key), NULL, &key) == FIM_ERR_KEY);
    CHECK(read_private(pem("ENCRYPTED PRIVATE KEY", vectors[0].private_key), "x", &key) ==
          FIM_ERR_KEY);
    /* An old format, for which OpenSSL would ask for a passphrase itself. Not a key, only test
     * data. */
    CHECK(read_private("-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
                       "DEK-Info: AES-256-CBC,00000000000000000000000000000000\n\n"
                       "AAAAAAAAAAAAAAAAAAAAAA==\n-----END PRIVATE KEY-----\n",
                       "x", &key) == FIM_ERR_KEY);
}

#define HEX "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define BASE64                                                                                     \
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
#define START "{\"format\":\"fim-signature\",\"version\":1,"
#define ALGORITHM "\"algorithm\":\"ed25519\","
#define KEY "\"key_fingerprint\":\"sha256:" HEX "\","
#define SIGNATURE "\"signature\":\"" BASE64 "\"}"

static void refuse(const char *text, const char *message) {
    fim_signature signature;
    fim_baseline_error error;
    CHECK(fim_signature_parse(text, strlen(text), &signature, &error) == FIM_ERR_BASELINE);
    CHECK_STR(error.message, message);
}

static void test_file(void) {
    static const char good[] = START ALGORITHM KEY SIGNATURE;
    fim_signature signature;
    fim_baseline_error error;
    CHECK(fim_signature_parse(good, strlen(good), &signature, &error) == FIM_OK);
    CHECK_STR(signature.key_fingerprint, "sha256:" HEX);
    char *text;
    size_t size;
    CHECK(fim_signature_write(&signature, &text, &size) == FIM_OK);
    fim_signature again;
    CHECK(fim_signature_parse(text, size, &again, &error) == FIM_OK);
    CHECK_STR(again.key_fingerprint, signature.key_fingerprint);
    CHECK(memcmp(again.signature, signature.signature, FIM_SIGNATURE_SIZE) == 0);
    free(text);

    refuse("", "the file is empty");
    refuse("{", "not valid JSON, or incomplete");
    refuse("[]", "not a FIM signature");
    refuse("{\"format\":\"fim-baseline\",\"version\":1}", "not a FIM signature");
    refuse("{\"format\":\"fim-signature\",\"version\":2,\"x\":1}", "unsupported format version");
    refuse("{\"format\":\"fim-signature\",\"version\":\"1\"}", "unsupported format version");
    refuse(START ALGORITHM KEY "\"extra\":1," SIGNATURE, "unknown field");
    refuse(START ALGORITHM KEY KEY SIGNATURE, "duplicate field");
    refuse(START KEY SIGNATURE, "unknown or missing \"algorithm\"");
    refuse(START "\"algorithm\":\"none\"," KEY SIGNATURE, "unknown or missing \"algorithm\"");
    const char *fingerprint = "invalid or missing \"key_fingerprint\"";
    refuse(START ALGORITHM SIGNATURE, fingerprint);
    refuse(START ALGORITHM "\"key_fingerprint\":\"" HEX "\"," SIGNATURE, fingerprint);
    refuse(START ALGORITHM "\"key_fingerprint\":\"sha512:" HEX "\"," SIGNATURE, fingerprint);
    const char *invalid = "invalid or missing \"signature\"";
    refuse(START ALGORITHM KEY "\"signature\":\"\"}", invalid);
    refuse(START ALGORITHM KEY "\"signature\":64}", invalid);
    refuse(START ALGORITHM KEY "\"signature\":\"AAAA\"}", invalid);
    refuse(START ALGORITHM KEY "\"signature\":\"AAAA" BASE64 "\"}", invalid);
    refuse(START ALGORITHM KEY "\"signature\":\"" BASE64 " \"}", invalid);
    refuse(START ALGORITHM "\"key_fingerprint\":\"sha256:" HEX "\"}", invalid);
}

int main(void) {
    test_vectors();
    test_encrypted_key();
    test_other_keys();
    test_file();
    return TEST_RESULT();
}
