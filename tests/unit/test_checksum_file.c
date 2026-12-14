#include "test.h"
#include "verification/checksum_file.h"

#define H16 "0123456789abcdef"
#define H64 H16 H16 H16 H16
#define H128 H64 H64
#define UPPER16 "0123456789ABCDEF"
#define UPPER64 UPPER16 UPPER16 UPPER16 UPPER16

static const fim_algorithm sha256 = FIM_ALG_SHA256;
static const fim_algorithm sha512 = FIM_ALG_SHA512;
static const fim_algorithm sha3 = FIM_ALG_SHA3_256;

static fim_checksums parse(const char *text, const fim_algorithm *algorithm) {
    fim_checksums checksums;
    CHECK(fim_checksums_parse(text, strlen(text), algorithm, &checksums) == FIM_OK);
    return checksums;
}

/* One line that is valid. */
static void check(const char *text, const fim_algorithm *algorithm, const char *name,
                  const char *digest) {
    fim_checksums checksums = parse(text, algorithm);
    CHECK(checksums.count == 1 && checksums.valid_count == 1);
    if (checksums.count == 1) {
        CHECK(checksums.items[0].is_valid);
        CHECK_STR(checksums.items[0].name, name);
        CHECK_STR(checksums.items[0].digest, digest);
    }
    fim_checksums_free(&checksums);
}

/* One line that is not. name is NULL if it is malformed. */
static void refuse(const char *text, const fim_algorithm *algorithm, const char *name) {
    fim_checksums checksums = parse(text, algorithm);
    CHECK(checksums.count == 1 && checksums.valid_count == 0);
    if (checksums.count == 1) {
        CHECK(!checksums.items[0].is_valid);
        if (name == NULL) {
            CHECK(checksums.items[0].name == NULL);
        } else {
            CHECK_STR(checksums.items[0].name, name);
        }
    }
    fim_checksums_free(&checksums);
}

static void test_plain(void) {
    check(H64 "  file\n", NULL, "file", "sha256:" H64);
    check(H64 " *file", NULL, "file", "sha256:" H64);
    check(H64 "  two words\r\n", NULL, "two words", "sha256:" H64);
    check(H64 "   leading space\n", NULL, " leading space", "sha256:" H64);
    check(UPPER64 "  file\n", NULL, "file", "sha256:" H64);
    check(H128 "  file\n", NULL, "file", "sha512:" H128);
    check(H64 "  file\n", &sha3, "file", "sha3-256:" H64);
    check(H64 "  ../x/\\y\n", NULL, "../x/\\y", "sha256:" H64);

    refuse(H64 "  file\n", &sha512, "file");
    refuse(H128 "  file\n", &sha256, "file");
    refuse(H16 "  file\n", NULL, "file");
    refuse(H128 H128 "  file\n", NULL, "file");
    refuse(H64 "  \n", NULL, NULL);
    refuse(H64 " file\n", NULL, NULL);
    refuse(H64 "\n", NULL, NULL);
    refuse(" " H64 "  file\n", NULL, NULL);
    refuse("x" H64 "  file\n", NULL, NULL);
    refuse("-----BEGIN PGP SIGNED MESSAGE-----\n", NULL, NULL);
}

static void test_tagged(void) {
    check("SHA256 (file) = " H64 "\n", NULL, "file", "sha256:" H64);
    check("SHA256 (file) = " UPPER64 "\n", &sha256, "file", "sha256:" H64);
    check("SHA512 (file) = " H128, NULL, "file", "sha512:" H128);
    check("SHA3-256 (file) = " H64 "\n", NULL, "file", "sha3-256:" H64);
    check("SHA256 (a) = b (c) = " H64 "\n", NULL, "a) = b (c", "sha256:" H64);
    refuse("SHA256 (file) = " H64 "\n", &sha3, "file");
    refuse("SHA256 (file) = " H128 "\n", NULL, "file");
    refuse("MD5 (file) = " H16 H16 "\n", NULL, "file");
    refuse("SHA256 () = " H64 "\n", NULL, NULL);
    refuse("SHA256 (file) " H64 "\n", NULL, NULL);
    refuse("SHA256 (file) = \n", NULL, NULL);
    refuse(") = a\n", NULL, NULL);
}

static void test_escapes(void) {
    check("\\" H64 "  a\\nb\\\\c\\rd\n", NULL, "a\nb\\c\rd", "sha256:" H64);
    check("\\SHA256 (a\\nb) = " H64 "\n", NULL, "a\nb", "sha256:" H64);
    refuse("\\" H64 "  a\\tb\n", NULL, NULL);
    refuse("\\" H64 "  a\\\n", NULL, NULL);
}

static void test_lines(void) {
    fim_checksums checksums = parse("# a comment\n\n" H64 "  one\njunk\n\r\n" H128 "  two", NULL);
    CHECK(checksums.count == 3 && checksums.valid_count == 2);
    if (checksums.count == 3) {
        CHECK(checksums.items[0].line == 3 && checksums.items[1].line == 4);
        CHECK(checksums.items[2].line == 6);
    }
    fim_checksums_free(&checksums);
    checksums = parse("", NULL);
    CHECK(checksums.count == 0);
    fim_checksums_free(&checksums);

    static const char with_nul[] = H64 "  a\0b\n";
    CHECK(fim_checksums_parse(with_nul, sizeof with_nul - 1, NULL, &checksums) == FIM_OK);
    CHECK(checksums.count == 1 && checksums.valid_count == 0);
    fim_checksums_free(&checksums);
}

static void test_from_text(void) {
    fim_algorithm algorithm;
    char digest[FIM_DIGEST_TEXT_SIZE];
    CHECK(fim_checksum_from_text("sha256:" UPPER64, &algorithm, digest));
    CHECK(algorithm == FIM_ALG_SHA256);
    CHECK_STR(digest, "sha256:" H64);
    CHECK(fim_checksum_from_text("sha3-256:" H64, &algorithm, digest));
    CHECK(algorithm == FIM_ALG_SHA3_256);
    CHECK(!fim_checksum_from_text(H64, &algorithm, digest));
    CHECK(!fim_checksum_from_text("sha256:", &algorithm, digest));
    CHECK(!fim_checksum_from_text("sha256:" H128, &algorithm, digest));
    CHECK(!fim_checksum_from_text("sha256:" H64 " ", &algorithm, digest));
    CHECK(!fim_checksum_from_text("sha512:" H128 H128, &algorithm, digest));
    CHECK(!fim_checksum_from_text("md5:" H16 H16, &algorithm, digest));
    CHECK(!fim_checksum_from_text("", &algorithm, digest));
}

int main(void) {
    test_plain();
    test_tagged();
    test_escapes();
    test_lines();
    test_from_text();
    return TEST_RESULT();
}
