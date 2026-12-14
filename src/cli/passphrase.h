/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CLI_PASSPHRASE_H
#define FIM_CLI_PASSPHRASE_H

#include "cli/args.h"
#include "crypto/sign.h"

typedef struct {
    char text[FIM_PASSPHRASE_MAX + 2]; /* with room to notice one that is too long */
    size_t size;
} fim_passphrase;

/*
 * Gets the passphrase of the key file from the place that the arguments name, or else from the
 * terminal; twice if it is a new one. Prints the reason if that fails, and returns the exit code.
 * The caller calls fim_passphrase_clear in any case.
 */
int fim_get_passphrase(const fim_args *args, const char *key_file, bool is_new,
                       fim_passphrase *passphrase);

void fim_passphrase_clear(fim_passphrase *passphrase);

#endif
