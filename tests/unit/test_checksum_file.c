/* SPDX-License-Identifier: Apache-2.0 */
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

/* line is that of the first invalid line. 0 means that there are no lines. */
static void refuse_signed(const char *text, size_t size, const fim_algorithm *algorithm,
                          uint64_t line) {
    fim_checksums checksums;
    uint64_t bad_line = 99;
    CHECK(fim_checksums_parse_signed(text, size, algorithm, &checksums, &bad_line) ==
          FIM_ERR_BASELINE);
    CHECK(bad_line == line);
    CHECK(checksums.count == 0 && checksums.items == NULL);
}

static void test_signed(void) {
    static const char good[] =
        H64 "  fim-0.9.0.zip\n" H128 " *a b\r\nSHA3-256 (..c) = " H64 "\n" H64 "  #d";
    fim_checksums checksums;
    uint64_t line = 99;
    CHECK(fim_checksums_parse_signed(good, sizeof good - 1, NULL, &checksums, &line) == FIM_OK);
    CHECK(checksums.count == 4 && checksums.valid_count == 4 && line == 0);
    if (checksums.count == 4) {
        CHECK_STR(checksums.items[0].name, "fim-0.9.0.zip");
        CHECK_STR(checksums.items[2].name, "..c");
        CHECK_STR(checksums.items[2].digest, "sha3-256:" H64);
        CHECK(checksums.items[3].line == 4);
    }
    fim_checksums_free(&checksums);

    /* Each is the second line, after a valid one, so that what was parsed must be discarded. */
    static const char *const bad[] = {
        "",                         /* empty, with a line after it */
        "# comment",                /* also starts like a name */
        "junk",                     /* no checksum */
        H64,                        /* no name */
        H16 "  file",               /* wrong length */
        H128 H128 "  file",         /* longer than any algorithm */
        "MD5 (file) = " H16 H16,    /* unknown algorithm */
        "SHA512 (file) = " H64,     /* wrong length for the named algorithm */
        H64 "  .",                  /* the directory itself */
        H64 "  ..",                 /* its parent */
        H64 "  ../file",            /* leaves the directory */
        H64 "  /etc/passwd",        /* absolute */
        H64 "  dir/file",           /* below */
        H64 "  .\\file",            /* the same on Windows */
        H64 "  C:file",             /* another directory on Windows */
        H64 "  file:stream",        /* not the main content on Windows */
        H64 "  CON",                /* a device on Windows */
        H64 "  nul.txt",            /* also with an extension */
        H64 "  com1. ",             /* and with dots and spaces after it */
        H64 "  CONOUT$",            /* the console */
        "\\" H64 "  a\\nb",         /* escapes */
        "\\" H64 "  file",          /* an escape that changes nothing */
        "SHA256 (dir/file) = " H64, /* tagged */
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char text[1024];
        int size = snprintf(text, sizeof text, H64 "  one\n%s\n" H64 "  three\n", bad[i]);
        CHECK(size > 0 && (size_t)size < sizeof text);
        refuse_signed(text, (size_t)size, NULL, 2);
    }
    static const char with_nul[] = H64 "  a\0b\n";
    refuse_signed(with_nul, sizeof with_nul - 1, NULL, 1);
    refuse_signed("", 0, NULL, 0);
    refuse_signed("\n", 1, NULL, 1);
    refuse_signed(H64 "  file\n", strlen(H64 "  file\n"), &sha512, 1);
    refuse_signed(H64 "  file\n\n", strlen(H64 "  file\n\n"), NULL, 2);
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
    test_signed();
    test_from_text();
    return TEST_RESULT();
}
