/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CLI_BASELINE_FILE_H
#define FIM_CLI_BASELINE_FILE_H

/* What the commands that use a baseline or another signed file have in common. */

#include "baseline/baseline.h"
#include "baseline/signature.h"
#include "cli/args.h"
#include "fs/fs.h"
#include "verification/checksum_file.h"

/*
 * The bytes of a baseline or checksum file, read once. They are verified first and parsed
 * afterwards, so that nobody can exchange the file in between.
 */
typedef struct {
    const char *path; /* as named by the user, who keeps it */
    char *data;
    size_t size;
    fim_signature_info signature;
} fim_baseline_file;

/*
 * Each of these prints the reason if it fails, and returns the exit code. On success, which is
 * FIM_EXIT_OK, the caller frees the result.
 */

/* Reads the key given with --pubkey. *key is NULL if path is NULL. */
int fim_load_public_key(const char *path, fim_key **key);

/*
 * Reads a baseline or checksum file, without parsing it. With a key, a valid signature by it is
 * required, or this fails with FIM_EXIT_SIGNATURE. Without one, this only warns if there is a
 * signature.
 */
int fim_read_baseline(const char *path, const fim_key *key, fim_baseline_file *file);

/* Reads only the file itself, and does not look for a signature. */
int fim_read_baseline_bytes(const char *path, fim_baseline_file *file);

/* Parses the bytes that fim_read_baseline has read. */
int fim_parse_baseline(const fim_baseline_file *file, fim_baseline *baseline);

/*
 * Parses the bytes of a checksum file that is or will be signed, by the strict rules. algorithm can
 * be NULL. On success the caller calls fim_checksums_free.
 */
int fim_parse_signed_checksums(const fim_baseline_file *file, const fim_algorithm *algorithm,
                               fim_checksums *checksums);

/*
 * Everything that scan and info do with args->baseline: reads it, verifies it if --pubkey is given,
 * parses it, and checks --expect-id and --not-before. On success the caller calls
 * fim_baseline_free.
 */
int fim_load_baseline(const fim_args *args, fim_signature_info *signature, fim_baseline *baseline);

void fim_baseline_file_free(fim_baseline_file *file);

/* The name of the signature of a file, or NULL if there is no memory. The caller frees it. */
char *fim_signature_path(const char *file);

/* Prints why a file could not be parsed. kind is the word for what it should be. */
void fim_print_parse_error(const char *path, const char *kind, fim_status status,
                           const fim_baseline_error *error);

/*
 * The largest baseline, checksum file or report that FIM reads, in bytes: 1 GiB. They are
 * untrusted, and each is read into memory whole.
 */
#define FIM_MAX_FILE_SIZE ((size_t)1 << 30)

/*
 * Reads a whole regular file, and no link. Returns FIM_ERR_TOO_LARGE, without reading it, if it is
 * larger than FIM_MAX_FILE_SIZE. The caller frees *data.
 */
fim_status fim_read_file(const char *path, char **data, size_t *size);

/*
 * The same for a private key or a passphrase. Returns FIM_ERR_KEY_EXPOSED, without reading it, if
 * other users can read the file. The caller frees *data with fim_secret_free.
 */
fim_status fim_read_secret_file(const char *path, char **data, size_t *size);

/* Opens a directory named by the user and finds its absolute path, which the caller frees. */
fim_status fim_open_root(const char *path, const fim_open_options *options, fim_node *root,
                         char **absolute);

#endif
