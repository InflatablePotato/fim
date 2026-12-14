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

/* What the signature will vouch for, before the passphrase is asked. */
static fim_status print_subject(const char *path, const fim_baseline *baseline) {
    fim_buffer text = {0};
    fim_text_field(&text, "Baseline:", path);
    fim_text_field(&text, "ID:", baseline->id);
    fim_text_field(&text, "Created:", baseline->created);
    fim_text_field(&text, "Host:", baseline->host);
    fim_text_field(&text, "Root:", baseline->root);
    fim_text_complete(&text, baseline);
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
    /* Only what FIM itself accepts is signed. The buffer stays, and is what is signed. */
    fim_baseline baseline = {0};
    char *path = NULL;
    fim_output *output = NULL;
    exit_code = fim_parse_baseline(&file, &baseline);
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
        fim_status status = print_subject(args->baseline, &baseline);
        exit_code = status == FIM_OK ? FIM_EXIT_OK : fail("standard output", status);
    }
    if (exit_code == FIM_EXIT_OK) {
        exit_code = sign_file(args, &file, path, output);
    }
    fim_output_close(output);
    free(path);
    fim_baseline_free(&baseline);
    fim_baseline_file_free(&file);
    return exit_code;
}
