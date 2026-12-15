/* SPDX-License-Identifier: Apache-2.0 */
/* Known-answer tests using the FIPS 180 and FIPS 202 example messages published by NIST. */
#include "crypto/digest.h"
#include "test.h"

#define MESSAGE_448 "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
#define MESSAGE_896                                                                                \
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"                                     \
    "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"

static const struct {
    const char *message;
    const char *sha256;
    const char *sha512;
    const char *sha3_256;
} vectors[] = {
    {"", "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "sha512:cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
     "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
     "sha3-256:a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"},
    {"abc", "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
     "sha512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "sha3-256:3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
    {MESSAGE_448, "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
     "sha512:204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
     "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
     "sha3-256:41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"},
    {MESSAGE_896, "sha256:cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
     "sha512:8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
     "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
     "sha3-256:916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18"},
};

/* Feeds the message repeats times, in pieces of at most chunk bytes. */
static void check_digest(fim_algorithm algorithm, const char *message, int repeats, size_t chunk,
                         const char *expected) {
    fim_digest *digest = NULL;
    char text[FIM_DIGEST_TEXT_SIZE] = "";

    CHECK(fim_digest_new(algorithm, &digest) == FIM_OK);
    if (digest == NULL) {
        return;
    }
    size_t length = strlen(message);
    for (int i = 0; i < repeats; i++) {
        for (size_t pos = 0; pos < length; pos += chunk) {
            size_t size = length - pos < chunk ? length - pos : chunk;
            CHECK(fim_digest_update(digest, message + pos, size) == FIM_OK);
        }
    }
    CHECK(fim_digest_final(digest, text) == FIM_OK);
    CHECK_STR(text, expected);
    fim_digest_free(digest);
}

static void test_vectors(void) {
    static const size_t chunks[] = {1, 7, 64, 1000};
    for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        for (size_t j = 0; j < sizeof chunks / sizeof chunks[0]; j++) {
            check_digest(FIM_ALG_SHA256, vectors[i].message, 1, chunks[j], vectors[i].sha256);
            check_digest(FIM_ALG_SHA512, vectors[i].message, 1, chunks[j], vectors[i].sha512);
            check_digest(FIM_ALG_SHA3_256, vectors[i].message, 1, chunks[j], vectors[i].sha3_256);
        }
    }
}

static void test_million_a(void) {
    check_digest(FIM_ALG_SHA256, "aaaaaaaaaa", 100000, 10,
                 "sha256:cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    check_digest(FIM_ALG_SHA512, "aaaaaaaaaa", 100000, 10,
                 "sha512:e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                 "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");
    check_digest(FIM_ALG_SHA3_256, "aaaaaaaaaa", 100000, 10,
                 "sha3-256:5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1");
}

static void test_names(void) {
    fim_algorithm algorithm = FIM_ALG_SHA256;
    CHECK(fim_algorithm_from_name("sha512", &algorithm) == FIM_OK);
    CHECK(algorithm == FIM_ALG_SHA512);
    CHECK(fim_algorithm_from_name("SHA512", &algorithm) == FIM_ERR_USAGE);
    CHECK(fim_algorithm_from_name("md5", &algorithm) == FIM_ERR_USAGE);
    CHECK(fim_algorithm_from_name("", &algorithm) == FIM_ERR_USAGE);
    CHECK_STR(fim_algorithm_name(FIM_ALG_SHA256), "sha256");
    CHECK_STR(fim_algorithm_label(FIM_ALG_SHA512), "SHA-512");
    CHECK(fim_algorithm_from_name("sha3-256", &algorithm) == FIM_OK);
    CHECK(algorithm == FIM_ALG_SHA3_256);
}

int main(void) {
    test_vectors();
    test_million_a();
    test_names();
    fim_digest_free(NULL);
    return TEST_RESULT();
}
