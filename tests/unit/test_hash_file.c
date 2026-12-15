/* SPDX-License-Identifier: Apache-2.0 */
/* Links, FIFOs and permissions need platform calls, so tests/integration covers those. */
#include "core/hash_file.h"
#include "test.h"

static const char file_name[] = "test_hash_file.tmp";
static const fim_open_options defaults = {.follow_symlinks = false};
static char block[FIM_READ_CHUNK_SIZE + 1];
static unsigned char pattern[3 * FIM_READ_CHUNK_SIZE + 1];
static fim_hasher *hasher; /* one for every file, as in a command */

static void write_bytes(const void *data, size_t size) {
    FILE *file = fopen(file_name, "wb");
    CHECK(file != NULL);
    if (file != NULL) {
        CHECK(fwrite(data, 1, size, file) == size);
        CHECK(fclose(file) == 0);
    }
}

static void check_file_of_a(size_t size, const char *expected) {
    char text[FIM_DIGEST_TEXT_SIZE] = "";
    fim_node node;

    write_bytes(block, size);
    CHECK(fim_fs_open_at(NULL, file_name, &defaults, &node) == FIM_OK);
    CHECK(node.is_open && !node.followed_link);
    CHECK(node.metadata.type == FIM_TYPE_REGULAR);
    CHECK(node.metadata.size == size);
    CHECK(node.metadata.link_count == 1);
    CHECK(node.metadata.has_mode != node.metadata.has_attributes);
    CHECK(node.metadata.modified.seconds > 1700000000);
    CHECK(node.metadata.modified.nanoseconds < 1000000000);
    CHECK(fim_hash_node(hasher, &node, FIM_ALG_SHA256, text) == FIM_OK);
    CHECK_STR(text, expected);
    CHECK(fim_fs_close(&node) == FIM_OK);
    CHECK(remove(file_name) == 0); /* on Windows this also proves the handle was closed */
}

/*
 * Another program already has the file open when it is hashed, and may write to it. Windows reports
 * that even without a write, because it may delay updating the times.
 */
static void check_open_writer(size_t added) {
    char text[FIM_DIGEST_TEXT_SIZE] = "untouched";
    fim_node node;

    write_bytes(block, 100);
    FILE *writer = fopen(file_name, "ab");
    CHECK(writer != NULL);
    if (writer == NULL) {
        return;
    }
    CHECK(fim_fs_open_at(NULL, file_name, &defaults, &node) == FIM_OK);
    CHECK(fwrite(block, 1, added, writer) == added && fflush(writer) == 0);

    fim_status status = fim_hash_node(hasher, &node, FIM_ALG_SHA256, text);
    if (node.writers_allowed) {
        CHECK(status == FIM_ERR_CHANGED || status == FIM_ERR_MAY_HAVE_CHANGED);
    } else {
        CHECK(status == (added > 0 ? FIM_ERR_CHANGED : FIM_OK));
    }
    if (status != FIM_OK) {
        CHECK_STR(text, "untouched");
    }
    CHECK(fim_fs_close(&node) == FIM_OK);
    CHECK(fclose(writer) == 0);
    CHECK(remove(file_name) == 0);
}

/*
 * The buffer of a hasher still holds the end of the file before. Content that differs from file to
 * file, and digests computed from memory, show that nothing of it reaches the digest.
 */
static void check_reused_buffer(size_t size, unsigned seed) {
    for (size_t i = 0; i < size; i++) {
        pattern[i] = (unsigned char)(i * 31 + seed);
    }
    fim_digest *digest;
    char expected[FIM_DIGEST_TEXT_SIZE] = "";
    CHECK(fim_digest_new(FIM_ALG_SHA512, &digest) == FIM_OK);
    CHECK(fim_digest_update(digest, pattern, size) == FIM_OK);
    CHECK(fim_digest_final(digest, expected) == FIM_OK);
    fim_digest_free(digest);

    char text[FIM_DIGEST_TEXT_SIZE] = "";
    fim_node node;
    write_bytes(pattern, size);
    CHECK(fim_fs_open_at(NULL, file_name, &defaults, &node) == FIM_OK);
    CHECK(fim_hash_node(hasher, &node, FIM_ALG_SHA512, text) == FIM_OK);
    CHECK_STR(text, expected);
    CHECK(fim_fs_close(&node) == FIM_OK);
    CHECK(remove(file_name) == 0);
}

static fim_status open_status(const char *path, bool follow_symlinks) {
    fim_open_options options = {.follow_symlinks = follow_symlinks};
    fim_node node;
    fim_status status = fim_fs_open_at(NULL, path, &options, &node);
    if (status == FIM_OK) {
        CHECK(fim_fs_close(&node) == FIM_OK);
    }
    return status;
}

int main(void) {
    memset(block, 'a', sizeof block);
    CHECK(fim_hasher_new(&hasher) == FIM_OK);
    if (hasher == NULL) {
        return TEST_RESULT();
    }

    check_file_of_a(0, "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    /* Expected values from sha256sum. */
    check_file_of_a(FIM_READ_CHUNK_SIZE - 1,
                    "sha256:6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42");
    check_file_of_a(FIM_READ_CHUNK_SIZE,
                    "sha256:bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a");
    check_file_of_a(FIM_READ_CHUNK_SIZE + 1,
                    "sha256:008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430");

    check_open_writer(0);
    check_open_writer(1);

    static const size_t sizes[] = {3 * FIM_READ_CHUNK_SIZE + 1,
                                   3 * FIM_READ_CHUNK_SIZE,
                                   FIM_READ_CHUNK_SIZE + 1,
                                   FIM_READ_CHUNK_SIZE,
                                   FIM_READ_CHUNK_SIZE - 1,
                                   1,
                                   0};
    size_t count = sizeof sizes / sizeof sizes[0];
    for (size_t i = 0; i < count; i++) { /* from large to small, */
        check_reused_buffer(sizes[i], (unsigned)i);
    }
    for (size_t i = count; i > 0; i--) { /* and back */
        check_reused_buffer(sizes[i - 1], (unsigned)(i + 100));
    }
    fim_hasher_free(hasher);

    CHECK(open_status("no-such-file.tmp", false) == FIM_ERR_NOT_FOUND);
    CHECK(open_status("no-such-dir/file", false) == FIM_ERR_NOT_FOUND);
    CHECK(open_status("", false) == FIM_ERR_NOT_FOUND);
    CHECK(open_status(".", false) == FIM_OK);
    CHECK(open_status(".", true) == FIM_OK);
    return TEST_RESULT();
}
