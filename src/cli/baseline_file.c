/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/baseline_file.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/output.h"

/* Signatures, keys and passphrases are much smaller. */
enum { SMALL_FILE_LIMIT = 65536 };

typedef struct {
    size_t limit;   /* in bytes */
    bool is_secret; /* refuse it if others can read it, and leave no copy in memory */
} read_options;

static void discard(char *buffer, size_t size, const read_options *options) {
    if (options->is_secret) {
        fim_secret_free(buffer, size);
    } else {
        free(buffer);
    }
}

/* Reads a whole open file. The caller frees *data. */
static fim_status read_all(fim_node *node, const read_options *options, char **data, size_t *size) {
    *data = NULL;
    *size = 0;
    if (node->metadata.size > options->limit) {
        return FIM_ERR_TOO_LARGE;
    }
    size_t capacity = (size_t)node->metadata.size + 1; /* one more byte, to see the end */
    char *buffer = malloc(capacity);
    size_t used = 0;
    while (buffer != NULL) {
        size_t count;
        fim_status status = fim_fs_read(node, buffer + used, capacity - used, &count);
        if (status != FIM_OK) {
            discard(buffer, capacity, options);
            return status;
        }
        if (count == 0) {
            *data = buffer;
            *size = used;
            return FIM_OK;
        }
        used += count;
        if (used == capacity) { /* it has grown */
            discard(buffer, capacity, options);
            return FIM_ERR_CHANGED;
        }
    }
    return FIM_ERR_NO_MEMORY;
}

static fim_status read_file(const char *path, const read_options *options, char **data,
                            size_t *size) {
    *data = NULL;
    *size = 0;
    fim_node node;
    fim_status status =
        fim_fs_open_at(NULL, path, &(fim_open_options){.include_offline = true}, &node);
    if (status != FIM_OK) {
        return status;
    }
    switch (node.metadata.type) {
    case FIM_TYPE_REGULAR:
        status = options->is_secret ? fim_fs_check_private(&node) : FIM_OK;
        if (status == FIM_OK) {
            status = read_all(&node, options, data, size);
        }
        break;
    case FIM_TYPE_DIRECTORY:
        status = FIM_ERR_IS_DIRECTORY;
        break;
    default:
        status = FIM_ERR_SPECIAL_FILE; /* also a link: what it leads to can be changed unseen */
        break;
    }
    (void)fim_fs_close(&node); /* only read from, so nothing can be lost */
    return status;
}

fim_status fim_read_file(const char *path, char **data, size_t *size) {
    return read_file(path, &(read_options){.limit = FIM_MAX_FILE_SIZE}, data, size);
}

static fim_status read_small_file(const char *path, char **data, size_t *size) {
    return read_file(path, &(read_options){.limit = SMALL_FILE_LIMIT}, data, size);
}

fim_status fim_read_secret_file(const char *path, char **data, size_t *size) {
    return read_file(path, &(read_options){.limit = SMALL_FILE_LIMIT, .is_secret = true}, data,
                     size);
}

void fim_print_parse_error(const char *path, const char *kind, fim_status status,
                           const fim_baseline_error *error) {
    if (status != FIM_ERR_BASELINE) {
        fim_print_message(path, fim_status_message(status));
        return;
    }
    char message[256];
    if (error->entry > 0) {
        (void)snprintf(message, sizeof message, "invalid %s: entry %zu: %s", kind, error->entry,
                       error->message);
    } else {
        (void)snprintf(message, sizeof message, "invalid %s: %s", kind, error->message);
    }
    fim_print_message(path, message);
}

int fim_load_public_key(const char *path, fim_key **key) {
    *key = NULL;
    if (path == NULL) {
        return FIM_EXIT_OK;
    }
    char *pem;
    size_t size;
    fim_status status = read_small_file(path, &pem, &size);
    if (status == FIM_OK) {
        status = fim_key_read_public(pem, size, key);
        fim_secret_free(pem, size); /* it can be a private key, given by mistake */
    }
    if (status != FIM_OK) {
        fim_print_message(path, fim_status_message(status));
    }
    return fim_status_exit_code(status);
}

char *fim_signature_path(const char *file) {
    static const char suffix[] = ".sig";
    size_t length = strlen(file);
    char *path = malloc(length + sizeof suffix);
    if (path != NULL) {
        memcpy(path, file, length);
        memcpy(path + length, suffix, sizeof suffix);
    }
    return path;
}

/* The part of a fingerprint that text shows: 8 digits after "sha256:". */
static int refuse_other_key(const char *path, const char *actual, const char *expected) {
    char message[128];
    const char *a = strchr(actual, ':') + 1; /* both are valid */
    const char *b = strchr(expected, ':') + 1;
    (void)snprintf(message, sizeof message, "signed with another key (%.8s, not %.8s)", a, b);
    fim_print_message(path, message);
    return FIM_EXIT_SIGNATURE;
}

/* Problems of the computer itself say nothing about the signature. */
static bool is_internal(fim_status status) {
    return status == FIM_ERR_NO_MEMORY || status == FIM_ERR_CRYPTO ||
           status == FIM_ERR_TOO_MANY_OPEN;
}

/* Verifies the bytes that will be parsed. */
static int verify(const fim_key *key, const char *path, fim_baseline_file *file) {
    char *data;
    size_t size;
    fim_status status = read_small_file(path, &data, &size);
    if (status != FIM_OK) {
        fim_print_message(path, status == FIM_ERR_NOT_FOUND
                                    ? "there is no signature, and --pubkey requires one"
                                    : fim_status_message(status));
        return is_internal(status) ? FIM_EXIT_IO : FIM_EXIT_SIGNATURE;
    }
    fim_signature signature;
    fim_baseline_error error;
    status = fim_signature_parse(data, size, &signature, &error);
    free(data);
    if (status != FIM_OK) {
        fim_print_parse_error(path, "signature", status, &error);
        return is_internal(status) ? FIM_EXIT_IO : FIM_EXIT_SIGNATURE;
    }
    char fingerprint[FIM_DIGEST_TEXT_SIZE];
    status = fim_key_fingerprint(key, fingerprint);
    if (status == FIM_OK && strcmp(signature.key_fingerprint, fingerprint) != 0) {
        return refuse_other_key(path, signature.key_fingerprint, fingerprint);
    }
    if (status == FIM_OK) {
        status = fim_key_verify(key, file->data, file->size, signature.signature);
    }
    if (status == FIM_OK) {
        file->signature.state = FIM_SIGNATURE_VALID;
        memcpy(file->signature.key_fingerprint, fingerprint, sizeof fingerprint);
        return FIM_EXIT_OK;
    }
    fim_print_message(file->path, status == FIM_ERR_SIGNATURE
                                      ? "invalid signature: the file or its signature is not what "
                                        "was signed with this key"
                                      : fim_status_message(status));
    return fim_status_exit_code(status);
}

/* Only looks whether there is something. Its content would prove nothing without a key. */
static bool signature_exists(const char *path) {
    fim_node node;
    fim_status status = fim_fs_open_at(NULL, path, &(fim_open_options){0}, &node);
    bool is_directory = node.metadata.type == FIM_TYPE_DIRECTORY;
    if (status == FIM_OK) {
        (void)fim_fs_close(&node); /* only looked at, so nothing can be lost */
    }
    return status != FIM_ERR_NOT_FOUND && !is_directory;
}

int fim_read_baseline_bytes(const char *path, fim_baseline_file *file) {
    *file = (fim_baseline_file){.path = path};
    fim_status status = fim_read_file(path, &file->data, &file->size);
    if (status != FIM_OK) {
        fim_print_message(path, status == FIM_ERR_TOO_LARGE
                                    ? "larger than 1 GiB, the most that FIM reads"
                                    : fim_status_message(status));
        return status == FIM_ERR_NO_MEMORY ? FIM_EXIT_IO : FIM_EXIT_BASELINE;
    }
    return FIM_EXIT_OK;
}

int fim_read_baseline(const char *path, const fim_key *key, fim_baseline_file *file) {
    int exit_code = fim_read_baseline_bytes(path, file);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    char *signature = fim_signature_path(path);
    if (signature == NULL) {
        fim_print_message(NULL, fim_status_message(FIM_ERR_NO_MEMORY));
        exit_code = FIM_EXIT_IO;
    } else if (key != NULL) {
        exit_code = verify(key, signature, file);
    } else if (signature_exists(signature)) {
        fim_print_message(signature, "warning: the signature was not checked (use --pubkey)");
    } else {
        file->signature.state = FIM_SIGNATURE_NONE;
    }
    free(signature);
    if (exit_code != FIM_EXIT_OK) {
        fim_baseline_file_free(file);
    }
    return exit_code;
}

int fim_parse_baseline(const fim_baseline_file *file, fim_baseline *baseline) {
    fim_baseline_error error;
    fim_status status = fim_baseline_parse(file->data, file->size, baseline, &error);
    if (status != FIM_OK) {
        fim_print_parse_error(file->path, "baseline", status, &error);
    }
    return fim_status_exit_code(status);
}

int fim_parse_signed_checksums(const fim_baseline_file *file, const fim_algorithm *algorithm,
                               fim_checksums *checksums) {
    uint64_t line;
    fim_status status =
        fim_checksums_parse_signed(file->data, file->size, algorithm, checksums, &line);
    if (status == FIM_ERR_BASELINE && line > 0) {
        char message[160];
        (void)snprintf(message, sizeof message,
                       "line %" PRIu64 " is not allowed in a signed checksum file (it needs a "
                       "known algorithm, a digest and a file name without a path)",
                       line);
        fim_print_message(file->path, message);
    } else if (status != FIM_OK) {
        fim_print_message(file->path, status == FIM_ERR_BASELINE ? "contains no checksums"
                                                                 : fim_status_message(status));
    }
    return fim_status_exit_code(status);
}

void fim_baseline_file_free(fim_baseline_file *file) {
    free(file->data);
    *file = (fim_baseline_file){0};
}

static int check_expected(const fim_args *args, const fim_baseline *baseline) {
    char message[128];
    if (args->expect_id != NULL && strcmp(args->expect_id, baseline->id) != 0) {
        (void)snprintf(message, sizeof message, "not the expected baseline: its ID is %s",
                       baseline->id);
    } else if (args->not_before[0] != '\0' && strcmp(baseline->created, args->not_before) < 0) {
        /* Both have the same form, in which later times sort after earlier ones. */
        (void)snprintf(message, sizeof message, "older than allowed: it was created %s",
                       baseline->created);
    } else {
        return FIM_EXIT_OK;
    }
    fim_print_message(args->baseline, message);
    return FIM_EXIT_BASELINE;
}

int fim_load_baseline(const fim_args *args, fim_signature_info *signature, fim_baseline *baseline) {
    fim_key *key;
    int exit_code = fim_load_public_key(args->pubkey, &key);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_baseline_file file;
    exit_code = fim_read_baseline(args->baseline, key, &file);
    fim_key_free(key);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    *signature = file.signature;
    exit_code = fim_parse_baseline(&file, baseline);
    fim_baseline_file_free(&file);
    if (exit_code == FIM_EXIT_OK) {
        exit_code = check_expected(args, baseline);
        if (exit_code != FIM_EXIT_OK) {
            fim_baseline_free(baseline);
        }
    }
    return exit_code;
}

fim_status fim_open_root(const char *path, const fim_open_options *options, fim_node *root,
                         char **absolute) {
    *absolute = NULL;
    fim_status status = fim_fs_open_at(NULL, path, options, root);
    if (status != FIM_OK) {
        return status;
    }
    if (root->metadata.type != FIM_TYPE_DIRECTORY) {
        status =
            root->metadata.type == FIM_TYPE_SYMLINK ? FIM_ERR_IS_SYMLINK : FIM_ERR_NOT_DIRECTORY;
    } else {
        status = fim_fs_handle_path(root, absolute);
    }
    if (status != FIM_OK) {
        (void)fim_fs_close(root); /* only read from, so nothing can be lost */
    }
    return status;
}
