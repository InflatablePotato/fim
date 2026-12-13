/* Links, FIFOs and permissions need platform calls, so tests/integration covers those. */
#include "core/hash_file.h"
#include "test.h"

static const char file_name[] = "test_hash_file.tmp";
static char block[FIM_READ_CHUNK_SIZE + 1];

static void write_file(const char *mode, size_t size) {
    FILE *file = fopen(file_name, mode);
    CHECK(file != NULL);
    if (file != NULL) {
        CHECK(fwrite(block, 1, size, file) == size);
        CHECK(fclose(file) == 0);
    }
}

static void check_file_of_a(size_t size, const char *expected) {
    char text[FIM_DIGEST_TEXT_SIZE] = "";
    fim_node node;

    write_file("wb", size);
    CHECK(fim_fs_open_at(NULL, file_name, false, &node) == FIM_OK);
    CHECK(node.is_open && !node.followed_link);
    CHECK(node.metadata.type == FIM_TYPE_REGULAR);
    CHECK(node.metadata.size == size);
    CHECK(node.metadata.link_count == 1);
    CHECK(node.metadata.has_mode != node.metadata.has_attributes);
    CHECK(node.metadata.modified.seconds > 1700000000);
    CHECK(node.metadata.modified.nanoseconds < 1000000000);
    CHECK(fim_hash_node(&node, FIM_ALG_SHA256, text) == FIM_OK);
    CHECK_STR(text, expected);
    CHECK(fim_fs_close(&node) == FIM_OK);
    CHECK(remove(file_name) == 0); /* on Windows this also proves the handle was closed */
}

/* The file changes after it was opened and before it is hashed. */
static void check_changed(const char *mode, size_t size) {
    char text[FIM_DIGEST_TEXT_SIZE] = "untouched";
    fim_node node;

    write_file("wb", 100);
    CHECK(fim_fs_open_at(NULL, file_name, false, &node) == FIM_OK);
    write_file(mode, size);
    CHECK(fim_hash_node(&node, FIM_ALG_SHA256, text) == FIM_ERR_CHANGED);
    CHECK_STR(text, "untouched");
    CHECK(fim_fs_close(&node) == FIM_OK);
    CHECK(remove(file_name) == 0);
}

static fim_status open_status(const char *path, bool follow_symlinks) {
    fim_node node;
    fim_status status = fim_fs_open_at(NULL, path, follow_symlinks, &node);
    if (status == FIM_OK) {
        CHECK(fim_fs_close(&node) == FIM_OK);
    }
    return status;
}

int main(void) {
    memset(block, 'a', sizeof block);

    check_file_of_a(0, "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    /* Expected values from sha256sum. */
    check_file_of_a(FIM_READ_CHUNK_SIZE - 1,
                    "sha256:6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42");
    check_file_of_a(FIM_READ_CHUNK_SIZE,
                    "sha256:bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a");
    check_file_of_a(FIM_READ_CHUNK_SIZE + 1,
                    "sha256:008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430");

    check_changed("ab", 1);
    check_changed("wb", 99);
    check_changed("wb", 0);

    CHECK(open_status("no-such-file.tmp", false) == FIM_ERR_NOT_FOUND);
    CHECK(open_status("no-such-dir/file", false) == FIM_ERR_NOT_FOUND);
    CHECK(open_status("", false) == FIM_ERR_NOT_FOUND);
    CHECK(open_status(".", false) == FIM_OK);
    CHECK(open_status(".", true) == FIM_OK);
    return TEST_RESULT();
}
