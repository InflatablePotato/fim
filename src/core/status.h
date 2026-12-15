/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_STATUS_H
#define FIM_CORE_STATUS_H

#include <stdbool.h>

/* Result of every function that can fail. FIM_OK is always zero. */
typedef enum {
    FIM_OK = 0,
    FIM_ERR_USAGE,
    FIM_ERR_NOT_FOUND,
    FIM_ERR_PERMISSION,
    FIM_ERR_IN_USE,
    FIM_ERR_IS_SYMLINK,
    FIM_ERR_SYMLINK_LOOP,
    FIM_ERR_DIRECTORY_LOOP,
    FIM_ERR_IS_DIRECTORY,
    FIM_ERR_NOT_DIRECTORY,
    FIM_ERR_SPECIAL_FILE,
    FIM_ERR_UNSUPPORTED_REPARSE,
    FIM_ERR_CHANGED,
    FIM_ERR_MAY_HAVE_CHANGED,
    FIM_ERR_OFFLINE,
    FIM_ERR_PSEUDO_FS,
    FIM_ERR_TOO_MANY_OPEN,
    FIM_ERR_NAME_TOO_LONG,
    FIM_ERR_NAME_ENCODING,
    FIM_ERR_INVALID_PATH,
    FIM_ERR_IO,
    FIM_ERR_NO_MEMORY,
    FIM_ERR_CRYPTO,
    FIM_ERR_EXISTS,
    FIM_ERR_BASELINE,
    FIM_ERR_SIGNATURE,
    FIM_ERR_KEY,
    FIM_ERR_KEY_EXPOSED,
    FIM_ERR_PASSPHRASE,
    FIM_ERR_TOO_LARGE,
    FIM_ERR_INTERRUPTED
} fim_status;

/* Process exit codes, spec section 7.3. 5 is for a signature that does not vouch for
 * a baseline, and for a wrong passphrase. */
enum {
    FIM_EXIT_OK = 0,
    FIM_EXIT_DIFFERENCES = 1,
    FIM_EXIT_USAGE = 2,
    FIM_EXIT_IO = 3,
    FIM_EXIT_BASELINE = 4,
    FIM_EXIT_SIGNATURE = 5
};

/* Short description for users. Never NULL. */
const char *fim_status_message(fim_status status);

int fim_status_exit_code(fim_status status);

/*
 * Combines the codes of two parts of the work: 5 > 4 > 3 > 1 > 0, spec section 7.3. A usage error
 * (2) ends a command before there is anything to combine it with, so it wins.
 */
int fim_exit_code_worst(int a, int b);

/* True if FIM deliberately did not read a file: a placeholder or a file on a pseudo-filesystem. */
bool fim_status_is_skip(fim_status status);

/* True if the content changed, or could have changed, while it was being read. */
bool fim_status_is_change(fim_status status);

#endif
