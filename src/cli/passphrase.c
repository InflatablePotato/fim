/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/passphrase.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/baseline_file.h"
#include "cli/output.h"
#include "core/path.h"
#include "fs/fs.h"

void fim_passphrase_clear(fim_passphrase *passphrase) {
    fim_secret_clear(passphrase, sizeof *passphrase);
}

static int refuse(const char *subject, const char *message) {
    fim_print_message(subject, message);
    return FIM_EXIT_USAGE;
}

/* Checks the rules that every passphrase follows, wherever it comes from. */
static int accept(const char *subject, const char *data, size_t size, fim_passphrase *passphrase) {
    if (size == 0) {
        return refuse(subject, "the passphrase is empty");
    }
    if (size > FIM_PASSPHRASE_MAX) {
        return refuse(subject, "the passphrase is longer than 1024 bytes");
    }
    if (memchr(data, '\0', size) != NULL) {
        return refuse(subject, "the passphrase contains a NUL byte");
    }
    memmove(passphrase->text, data, size);
    passphrase->text[size] = '\0';
    passphrase->size = size;
    return fim_path_is_text(passphrase->text)
               ? FIM_EXIT_OK
               : refuse(subject, "the passphrase is not valid UTF-8");
}

static int read_from_file(const char *path, fim_passphrase *passphrase) {
    char *data;
    size_t size;
    fim_status status = fim_read_secret_file(path, &data, &size);
    if (status != FIM_OK) {
        fim_print_message(path, fim_status_message(status));
        return fim_status_exit_code(status);
    }
    size_t length = size;
    if (length > 0 && data[length - 1] == '\n') { /* most editors add it */
        length--;
        length -= length > 0 && data[length - 1] == '\r' ? 1 : 0;
    }
    int exit_code = accept(path, data, length, passphrase);
    fim_secret_free(data, size);
    return exit_code;
}

static int read_from_environment(const char *name, fim_passphrase *passphrase) {
    char *value;
    fim_status status = fim_fs_environment(name, &value);
    if (status == FIM_ERR_NOT_FOUND) {
        return refuse(name, "this environment variable is not set");
    }
    if (status != FIM_OK) {
        fim_print_message(name, fim_status_message(status));
        return fim_status_exit_code(status);
    }
    int exit_code = accept(name, value, strlen(value), passphrase);
    fim_secret_free(value, strlen(value));
    return exit_code;
}

/* Asks once. The text ends up in passphrase. */
static int ask(const char *question, const char *key_file, fim_passphrase *passphrase) {
    char *escaped;
    fim_status status = fim_escape_name(key_file, &escaped);
    if (status == FIM_OK) {
        size_t size = strlen(question) + strlen(escaped) + 3;
        char *prompt = malloc(size);
        if (prompt == NULL) {
            status = FIM_ERR_NO_MEMORY;
        } else {
            (void)snprintf(prompt, size, "%s%s: ", question, escaped);
            status = fim_fs_read_secret(prompt, passphrase->text, sizeof passphrase->text,
                                        &passphrase->size);
            free(prompt);
        }
        free(escaped);
    }
    if (status == FIM_ERR_NOT_FOUND) {
        return refuse(NULL, "no terminal to ask for the passphrase (use --passphrase-file or "
                            "--passphrase-env)");
    }
    if (status == FIM_ERR_TOO_LARGE) {
        return refuse(NULL, "the passphrase is longer than 1024 bytes");
    }
    if (status != FIM_OK) {
        fim_print_message(status == FIM_ERR_INTERRUPTED ? NULL : "terminal",
                          fim_status_message(status));
        return fim_status_exit_code(status);
    }
    return accept(NULL, passphrase->text, passphrase->size, passphrase);
}

static int ask_on_terminal(const char *key_file, bool is_new, fim_passphrase *passphrase) {
    int exit_code = ask("Passphrase for ", key_file, passphrase);
    if (exit_code != FIM_EXIT_OK || !is_new) {
        return exit_code;
    }
    fim_passphrase again = {0};
    exit_code = ask("Repeat the passphrase for ", key_file, &again);
    if (exit_code == FIM_EXIT_OK &&
        (again.size != passphrase->size || memcmp(again.text, passphrase->text, again.size) != 0)) {
        exit_code = refuse(NULL, "the passphrases are not the same");
    }
    fim_passphrase_clear(&again);
    return exit_code;
}

int fim_get_passphrase(const fim_args *args, const char *key_file, bool is_new,
                       fim_passphrase *passphrase) {
    *passphrase = (fim_passphrase){0};
    if (args->passphrase_file != NULL) {
        return read_from_file(args->passphrase_file, passphrase);
    }
    if (args->passphrase_env != NULL) {
        return read_from_environment(args->passphrase_env, passphrase);
    }
    return ask_on_terminal(key_file, is_new, passphrase);
}
