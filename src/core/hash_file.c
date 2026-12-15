/* SPDX-License-Identifier: Apache-2.0 */
#include "core/hash_file.h"

#include <stdlib.h>

#include "core/interrupt.h"
#include "core/progress.h"

struct fim_hasher {
    unsigned char buffer[FIM_READ_CHUNK_SIZE];
};

fim_status fim_hasher_new(fim_hasher **hasher) {
    *hasher = malloc(sizeof **hasher);
    return *hasher == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
}

void fim_hasher_free(fim_hasher *hasher) {
    free(hasher);
}

static fim_status hash_stream(fim_node *node, fim_digest *digest, unsigned char *buffer,
                              uint64_t *total) {
    *total = 0;
    for (;;) {
        if (fim_interrupted()) {
            return FIM_ERR_INTERRUPTED;
        }
        size_t count;
        fim_status status = fim_fs_read(node, buffer, FIM_READ_CHUNK_SIZE, &count);
        if (status != FIM_OK || count == 0) {
            return status;
        }
        *total += count;
        fim_progress_add(0, count);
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
static fim_status check_unchanged(const fim_node *node, uint64_t bytes_read) {
    fim_metadata now;
    fim_status status = fim_fs_metadata(node, &now);
    if (status != FIM_OK) {
        return status;
    }
    const fim_metadata *before = &node->metadata;
    /* Pseudo-files such as those in /proc report size 0 whatever they contain. */
    if (before->size != 0 && bytes_read != before->size) {
        return FIM_ERR_CHANGED;
    }
    /* Fetching the content of a cloud placeholder can itself move the change time. */
    bool same_change_time = node->was_offline || same_time(now.changed, before->changed);
    bool unchanged = now.type == before->type && now.volume == before->volume &&
                     now.file_id[0] == before->file_id[0] && now.file_id[1] == before->file_id[1] &&
                     now.size == before->size && now.link_count == before->link_count &&
                     same_time(now.modified, before->modified) && same_change_time;
    if (!unchanged) {
        return FIM_ERR_CHANGED;
    }
    /* The system may not update the times until the other program closes the file. */
    return node->writers_allowed ? FIM_ERR_MAY_HAVE_CHANGED : FIM_OK;
}

fim_status fim_hash_node(fim_hasher *hasher, fim_node *node, fim_algorithm algorithm,
                         char text[FIM_DIGEST_TEXT_SIZE]) {
    fim_digest *digest = NULL;
    uint64_t bytes_read = 0;
    fim_status status = fim_digest_new(algorithm, &digest);
    if (status == FIM_OK) {
        status = hash_stream(node, digest, hasher->buffer, &bytes_read);
    }
    if (status == FIM_OK) {
        status = check_unchanged(node, bytes_read);
    }
    if (status == FIM_OK) {
        status = fim_digest_final(digest, text);
    }
    fim_digest_free(digest);
    return status;
}

fim_status fim_hash_with_retry(fim_hasher *hasher, const fim_node *parent, const char *name,
                               const fim_open_options *options, bool already_retried,
                               fim_node *node, fim_algorithm algorithm,
                               char text[FIM_DIGEST_TEXT_SIZE]) {
    fim_status status = fim_hash_node(hasher, node, algorithm, text);
    if (!fim_status_is_change(status) || already_retried) {
        return status;
    }
    (void)fim_fs_close(node); /* only read from, so nothing can be lost */
    status = fim_fs_open_at(parent, name, options, node);
    if (status != FIM_OK) {
        return status;
    }
    if (node->metadata.type != FIM_TYPE_REGULAR) {
        return FIM_ERR_CHANGED; /* something else has taken its place */
    }
    return fim_hash_node(hasher, node, algorithm, text);
}
