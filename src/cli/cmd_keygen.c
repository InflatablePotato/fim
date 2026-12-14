/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/commands.h"
#include "cli/output.h"
#include "cli/passphrase.h"
#include "fs/fs.h"
#include "reporting/text.h"

/* "signing.key" gives "signing.pub", and any other name gets ".pub" added. */
static char *public_name(const char *private_name) {
    static const char old_end[] = ".key";
    static const char new_end[] = ".pub";
    size_t length = strlen(private_name);
    size_t end = sizeof old_end - 1;
    if (length > end && strcmp(private_name + length - end, old_end) == 0) {
        length -= end;
    }
    char *name = malloc(length + sizeof new_end);
    if (name != NULL) {
        memcpy(name, private_name, length);
        memcpy(name + length, new_end, sizeof new_end);
    }
    return name;
}

static int fail(const char *subject, fim_status status) {
    fim_print_message(subject, fim_status_message(status));
    return fim_status_exit_code(status);
}

/* A key is never replaced, because a lost one cannot be recovered. */
static int open_file(const char *path, fim_output_access access, fim_output **file) {
    fim_status status = fim_output_open(path, false, access, file);
    if (status == FIM_ERR_EXISTS) {
        fim_print_message(path, "already exists, and keygen never replaces a file");
        return FIM_EXIT_USAGE;
    }
    return status == FIM_OK ? FIM_EXIT_OK : fail(path, status);
}

/* The public key first, so that a failure cannot leave a private key without it. */
static int write_files(const fim_args *args, const char *public_path, const fim_key *key,
                       const fim_passphrase *passphrase, fim_output *private_file,
                       fim_output *public_file) {
    char *public_pem;
    size_t public_size;
    fim_status status = fim_key_write_public(key, &public_pem, &public_size);
    if (status != FIM_OK) {
        return fail(public_path, status);
    }
    char *private_pem;
    size_t private_size;
    status = fim_key_write_private(key, args->no_passphrase ? NULL : passphrase->text,
                                   passphrase->size, &private_pem, &private_size);
    if (status != FIM_OK) {
        free(public_pem);
        return fail(args->output, status);
    }
    int exit_code = FIM_EXIT_OK;
    status = fim_output_commit(public_file, public_pem, public_size);
    if (status != FIM_OK) {
        exit_code = fail(public_path, status);
    } else {
        status = fim_output_commit(private_file, private_pem, private_size);
        if (status != FIM_OK) {
            exit_code = fail(args->output, status);
            fim_print_message(public_path, "this public key has no private key; delete it");
        }
    }
    fim_secret_free(private_pem, private_size);
    free(public_pem);
    return exit_code;
}

static int print_result(const fim_args *args, const char *public_path, const fim_key *key) {
    char fingerprint[FIM_DIGEST_TEXT_SIZE];
    fim_status status = fim_key_fingerprint(key, fingerprint);
    if (status == FIM_OK) {
        fim_buffer text = {0};
        fim_text_field(&text, "Private key:", args->output);
        fim_text_field(&text, "Encrypted:", args->no_passphrase ? "no" : "yes");
        fim_text_field(&text, "Public key:", public_path);
        fim_text_field(&text, "Fingerprint:", fingerprint);
        status = fim_buffer_print(&text);
    }
    return status == FIM_OK ? FIM_EXIT_OK : fail("standard output", status);
}

static int make_keys(const fim_args *args, const char *public_path, fim_output *private_file,
                     fim_output *public_file) {
    fim_passphrase passphrase = {0};
    int exit_code = args->no_passphrase ? FIM_EXIT_OK
                                        : fim_get_passphrase(args, args->output, true, &passphrase);
    fim_key *key = NULL;
    if (exit_code == FIM_EXIT_OK) {
        fim_status status = fim_key_generate(&key);
        exit_code = status == FIM_OK ? write_files(args, public_path, key, &passphrase,
                                                   private_file, public_file)
                                     : fail(NULL, status);
    }
    fim_passphrase_clear(&passphrase);
    if (exit_code == FIM_EXIT_OK) {
        exit_code = print_result(args, public_path, key);
    }
    fim_key_free(key);
    return exit_code;
}

int fim_run_keygen(const fim_args *args) {
    char *public_path = public_name(args->output);
    if (public_path == NULL) {
        return fail(NULL, FIM_ERR_NO_MEMORY);
    }
    /* Both before anything is asked or made. */
    fim_output *private_file = NULL;
    fim_output *public_file = NULL;
    int exit_code = open_file(args->output, FIM_OUTPUT_PRIVATE, &private_file);
    if (exit_code == FIM_EXIT_OK) {
        exit_code = open_file(public_path, FIM_OUTPUT_PUBLIC, &public_file);
    }
    if (exit_code == FIM_EXIT_OK) {
        exit_code = make_keys(args, public_path, private_file, public_file);
    }
    fim_output_close(public_file);
    fim_output_close(private_file);
    free(public_path);
    return exit_code;
}
