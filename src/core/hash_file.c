#include "core/hash_file.h"

#include <stdlib.h>

static fim_status hash_stream(fim_node *node, fim_digest *digest, unsigned char *buffer) {
    for (;;) {
        size_t count;
        fim_status status = fim_fs_read(node, buffer, FIM_READ_CHUNK_SIZE, &count);
        if (status != FIM_OK || count == 0) {
            return status;
        }
        status = fim_digest_update(digest, buffer, count);
        if (status != FIM_OK) {
            return status;
        }
    }
}

static bool same_time(fim_time a, fim_time b) {
    return a.seconds == b.seconds && a.nanoseconds == b.nanoseconds;
}

/*
 * The change time catches a write whose modification time was then set back. It also moves when
 * only metadata changes, which is reported too: a false alarm is better than a wrong digest.
 */
static fim_status check_unchanged(const fim_node *node) {
    fim_metadata now;
    fim_status status = fim_fs_metadata(node, &now);
    if (status != FIM_OK) {
        return status;
    }
    const fim_metadata *before = &node->metadata;
    bool unchanged = now.type == before->type && now.volume == before->volume &&
                     now.file_id[0] == before->file_id[0] && now.file_id[1] == before->file_id[1] &&
                     now.size == before->size && now.link_count == before->link_count &&
                     same_time(now.modified, before->modified) &&
                     same_time(now.changed, before->changed);
    return unchanged ? FIM_OK : FIM_ERR_CHANGED;
}

fim_status fim_hash_node(fim_node *node, fim_algorithm algorithm, char text[FIM_DIGEST_TEXT_SIZE]) {
    fim_digest *digest = NULL;
    unsigned char *buffer = malloc(FIM_READ_CHUNK_SIZE);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    fim_status status = fim_digest_new(algorithm, &digest);
    if (status == FIM_OK) {
        status = hash_stream(node, digest, buffer);
    }
    if (status == FIM_OK) {
        status = check_unchanged(node);
    }
    if (status == FIM_OK) {
        status = fim_digest_final(digest, text);
    }
    fim_digest_free(digest);
    free(buffer);
    return status;
}
