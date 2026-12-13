#ifndef FIM_CORE_HASH_FILE_H
#define FIM_CORE_HASH_FILE_H

#include <stdbool.h>

#include "core/status.h"
#include "crypto/digest.h"

/* Files are streamed in chunks of this size, whatever their length. */
#define FIM_READ_CHUNK_SIZE 65536

/* Hashes one regular file. text is written only on success. */
fim_status fim_hash_file(const char *path, fim_algorithm algorithm, bool follow_symlinks,
                         char text[FIM_DIGEST_TEXT_SIZE]);

#endif
