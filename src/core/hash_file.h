/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_HASH_FILE_H
#define FIM_CORE_HASH_FILE_H

#include "core/status.h"
#include "crypto/digest.h"
#include "fs/fs.h"

/* Files are streamed in chunks of this size, whatever their length. */
#define FIM_READ_CHUNK_SIZE 65536

/*
 * Hashes an open regular file from its start. Returns FIM_ERR_CHANGED if its metadata now differs
 * from node->metadata, which was read when it was opened, or if the number of bytes read is not the
 * size at that time (spec section 5.3). Returns FIM_ERR_MAY_HAVE_CHANGED if nothing differs but
 * another program could write to the file. text is written only on success. A node can be hashed
 * only once.
 */
fim_status fim_hash_node(fim_node *node, fim_algorithm algorithm, char text[FIM_DIGEST_TEXT_SIZE]);

/*
 * Hashes a node like fim_hash_node. If it changed, or could have changed, opens it again as name in
 * parent (as fim_fs_open_at does) and tries once more, unless already_retried is set. *node is then
 * the file that was opened last, so its metadata belongs to the digest; the caller still closes it.
 */
fim_status fim_hash_with_retry(const fim_node *parent, const char *name,
                               const fim_open_options *options, bool already_retried,
                               fim_node *node, fim_algorithm algorithm,
                               char text[FIM_DIGEST_TEXT_SIZE]);

#endif
