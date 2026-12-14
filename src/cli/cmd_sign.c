/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>

#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "cli/passphrase.h"
#include "cli/report_file.h"
#include "fs/fs.h"
#include "reporting/text.h"

static int fail(const char *subject, fim_status status) {
    fim_print_message(subject, fim_status_message(status));
    return fim_status_exit_code(status);
}

/* Asks for a passphrase only if the key has one. */
static int load_private_key(const fim_args *args, fim_key **key) {
    *key = NULL;
    char *pem;
    size_t size;
    fim_status status = fim_read_secret_file(args->key, &pem, &size);
    if (status != FIM_OK) {
        return fail(args->key, status);
    }
    fim_passphrase passphrase = {0};
    int exit_code = fim_key_is_encrypted(pem, size)
                        ? fim_get_passphrase(args, args->key, false, &passphrase)
                        : FIM_EXIT_OK;
    if (exit_code == FIM_EXIT_OK) {
        status = fim_key_read_private(pem, size, passphrase.text, passphrase.size, key);
        exit_code = status == FIM_OK ? FIM_EXIT_OK : fail(args->key, status);
    }
    fim_passphrase_clear(&passphrase);
    fim_secret_free(pem, size);
    return exit_code;
}

/* What is signed. Only one of the two is used. */
typedef struct {
    bool is_baseline;
    fim_baseline baseline;
    fim_checksums checksums;
} sign_subject;

/* A checksum line starts with a digit or the name of an algorithm, so this cannot be mistaken. */
static bool looks_like_json(const fim_baseline_file *file) {
    size_t i = 0;
    while (i < file->size && (file->data[i] == ' ' || file->data[i] == '\t' ||
                              file->data[i] == '\r' || file->data[i] == '\n')) {
        i++;
    }
    return i < file->size && file->data[i] == '{';
}

/* Only what FIM itself accepts is signed. On success the caller calls free_subject. */
static int parse_subject(const fim_baseline_file *file, sign_subject *subject) {
    *subject = (sign_subject){.is_baseline = looks_like_json(file)};
    return subject->is_baseline ? fim_parse_baseline(file, &subject->baseline)
                                : fim_parse_signed_checksums(file, NULL, &subject->checksums);
}

static void free_subject(sign_subject *subject) {
    if (subject->is_baseline) {
        fim_baseline_free(&subject->baseline);
    } else {
        fim_checksums_free(&subject->checksums);
    }
}

/* What the signature will vouch for, before the passphrase is asked. */
static fim_status print_subject(const char *path, const sign_subject *subject) {
    fim_buffer text = {0};
    if (subject->is_baseline) {
        const fim_baseline *baseline = &subject->baseline;
        fim_text_field(&text, "Baseline:", path);
        fim_text_field(&text, "ID:", baseline->id);
        fim_text_field(&text, "Created:", baseline->created);
        fim_text_field(&text, "Host:", baseline->host);
        fim_text_field(&text, "Root:", baseline->root);
        fim_text_complete(&text, baseline);
        return fim_buffer_print(&text);
    }
    fim_text_field(&text, "Checksums:", path);
    for (size_t i = 0; i < subject->checksums.count; i++) {
        const fim_checksum *item = &subject->checksums.items[i];
        fim_buffer_format(&text, "  %s  ", item->digest);
        fim_buffer_add_name(&text, item->name);
        fim_buffer_add(&text, "\n");
    }
    return fim_buffer_print(&text);
}

static fim_status make_signature(const fim_key *key, const fim_baseline_file *file, char **text,
                                 size_t *size, fim_signature *signature) {
    *text = NULL;
    fim_status status = fim_key_fingerprint(key, signature->key_fingerprint);
    if (status == FIM_OK) {
        status = fim_key_sign(key, file->data, file->size, signature->signature);
    }
    if (status == FIM_OK) { /* a fault in the computation must not be published */
        status = fim_key_verify(key, file->data, file->size, signature->signature);
        status = status == FIM_ERR_SIGNATURE ? FIM_ERR_CRYPTO : status;
    }
    return status == FIM_OK ? fim_signature_write(signature, text, size) : status;
}

static int sign_file(const fim_args *args, const fim_baseline_file *file, const char *path,
                     fim_output *output) {
    fim_key *key;
    int exit_code = load_private_key(args, &key);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_signature signature;
    char *text;
    size_t size;
    fim_status status = make_signature(key, file, &text, &size, &signature);
    fim_key_free(key);
    if (status == FIM_OK) {
        status = fim_output_commit(output, text, size);
    }
    free(text);
    if (status != FIM_OK) {
        return fail(path, status);
    }
    fim_buffer result = {0};
    fim_text_field(&result, "Key:", signature.key_fingerprint);
    fim_text_field(&result, "Signature:", path);
    status = fim_buffer_print(&result);
    return status == FIM_OK ? FIM_EXIT_OK : fail("standard output", status);
}

int fim_run_sign(const fim_args *args) {
    fim_baseline_file file;
    int exit_code = fim_read_baseline_bytes(args->baseline, &file);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    sign_subject subject; /* file keeps the bytes, which are what is signed */
    char *path = NULL;
    fim_output *output = NULL;
    exit_code = parse_subject(&file, &subject);
    if (exit_code == FIM_EXIT_OK) {
        path = fim_signature_path(args->baseline);
        exit_code = path == NULL ? fail(NULL, FIM_ERR_NO_MEMORY) : FIM_EXIT_OK;
    }
    if (exit_code == FIM_EXIT_OK && fim_is_same_file(path, args->key)) {
        fim_print_message(path, "the signature would replace the private key");
        exit_code = FIM_EXIT_USAGE;
    }
    if (exit_code == FIM_EXIT_OK) {
        fim_status status = fim_output_open(path, args->force, FIM_OUTPUT_PUBLIC, &output);
        exit_code = status == FIM_OK ? FIM_EXIT_OK : fail(path, status);
    }
    if (exit_code == FIM_EXIT_OK) {
        fim_status status = print_subject(args->baseline, &subject);
        exit_code = status == FIM_OK ? FIM_EXIT_OK : fail("standard output", status);
    }
    if (exit_code == FIM_EXIT_OK) {
        exit_code = sign_file(args, &file, path, output);
    }
    fim_output_close(output);
    free(path);
    free_subject(&subject);
    fim_baseline_file_free(&file);
    return exit_code;
}
