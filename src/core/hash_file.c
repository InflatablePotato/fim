#include "core/hash_file.h"

#include <stdlib.h>

#include "fs/fs.h"

static fim_status hash_stream(fim_file *file, fim_digest *digest, unsigned char *buffer) {
    for (;;) {
        size_t count;
        fim_status status = fim_fs_read(file, buffer, FIM_READ_CHUNK_SIZE, &count);
        if (status != FIM_OK || count == 0) {
            return status;
        }
        status = fim_digest_update(digest, buffer, count);
        if (status != FIM_OK) {
            return status;
        }
    }
}

fim_status fim_hash_file(const char *path, fim_algorithm algorithm, bool follow_symlinks,
                         char text[FIM_DIGEST_TEXT_SIZE]) {
    fim_file file;
    fim_status status = fim_fs_open(path, follow_symlinks, &file);
    if (status != FIM_OK) {
        return status;
    }

    fim_digest *digest = NULL;
    unsigned char *buffer = malloc(FIM_READ_CHUNK_SIZE);
    if (buffer == NULL) {
        status = FIM_ERR_NO_MEMORY;
    } else {
        status = fim_digest_new(algorithm, &digest);
    }
    if (status == FIM_OK) {
        status = hash_stream(&file, digest, buffer);
    }

    fim_status close_status = fim_fs_close(&file);
    if (status == FIM_OK) {
        status = close_status;
    }
    if (status == FIM_OK) {
        status = fim_digest_final(digest, text);
    }

    fim_digest_free(digest);
    free(buffer);
    return status;
}
