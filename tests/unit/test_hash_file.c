/* Links, FIFOs and permissions need platform calls, so tests/integration covers those. */
#include "core/hash_file.h"
#include "test.h"

static const char file_name[] = "test_hash_file.tmp";

static void check_file_of_a(size_t size, const char *expected) {
    static char block[FIM_READ_CHUNK_SIZE + 1];
    char text[FIM_DIGEST_TEXT_SIZE] = "";

    memset(block, 'a', sizeof block);
    FILE *file = fopen(file_name, "wb");
    CHECK(file != NULL);
    if (file == NULL) {
        return;
    }
    CHECK(fwrite(block, 1, size, file) == size);
    CHECK(fclose(file) == 0);

    CHECK(fim_hash_file(file_name, FIM_ALG_SHA256, false, text) == FIM_OK);
    CHECK_STR(text, expected);
    CHECK(remove(file_name) == 0); /* on Windows this also proves the handle was closed */
}

int main(void) {
    char text[FIM_DIGEST_TEXT_SIZE] = "untouched";

    check_file_of_a(0, "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    /* Expected values from sha256sum. */
    check_file_of_a(FIM_READ_CHUNK_SIZE - 1,
                    "sha256:6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42");
    check_file_of_a(FIM_READ_CHUNK_SIZE,
                    "sha256:bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a");
    check_file_of_a(FIM_READ_CHUNK_SIZE + 1,
                    "sha256:008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430");

    CHECK(fim_hash_file("no-such-file.tmp", FIM_ALG_SHA256, false, text) == FIM_ERR_NOT_FOUND);
    CHECK(fim_hash_file("", FIM_ALG_SHA256, false, text) == FIM_ERR_NOT_FOUND);
    CHECK(fim_hash_file(".", FIM_ALG_SHA256, false, text) == FIM_ERR_IS_DIRECTORY);
    CHECK(fim_hash_file(".", FIM_ALG_SHA256, true, text) == FIM_ERR_IS_DIRECTORY);
    CHECK_STR(text, "untouched");
    return TEST_RESULT();
}
