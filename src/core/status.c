/* SPDX-License-Identifier: Apache-2.0 */
#include "core/status.h"

const char *fim_status_message(fim_status status) {
    switch (status) {
    case FIM_OK:
        return "success";
    case FIM_ERR_USAGE:
        return "invalid usage";
    case FIM_ERR_NOT_FOUND:
        return "not found";
    case FIM_ERR_PERMISSION:
        return "permission denied";
    case FIM_ERR_IN_USE:
        return "in use by another process";
    case FIM_ERR_IS_SYMLINK:
        return "is a symbolic link (use --follow-symlinks to follow it)";
    case FIM_ERR_SYMLINK_LOOP:
        return "too many levels of symbolic links";
    case FIM_ERR_DIRECTORY_LOOP:
        return "link leads back to a directory that contains it";
    case FIM_ERR_IS_DIRECTORY:
        return "is a directory";
    case FIM_ERR_NOT_DIRECTORY:
        return "is not a directory";
    case FIM_ERR_SPECIAL_FILE:
        return "is not a regular file";
    case FIM_ERR_UNSUPPORTED_REPARSE:
        return "unsupported type of reparse point";
    case FIM_ERR_CHANGED:
        return "changed while being hashed";
    case FIM_ERR_MAY_HAVE_CHANGED:
        return "in use, may have changed";
    case FIM_ERR_OFFLINE:
        return "cloud placeholder, not downloaded";
    case FIM_ERR_PSEUDO_FS:
        return "pseudo-filesystem";
    case FIM_ERR_TOO_MANY_OPEN:
        return "too many open files";
    case FIM_ERR_NAME_TOO_LONG:
        return "name too long";
    case FIM_ERR_NAME_ENCODING:
        return "name is not valid Unicode";
    case FIM_ERR_INVALID_PATH:
        return "not a valid relative path";
    case FIM_ERR_IO:
        return "I/O error";
    case FIM_ERR_NO_MEMORY:
        return "out of memory";
    case FIM_ERR_CRYPTO:
        return "cryptographic library error";
    case FIM_ERR_EXISTS:
        return "already exists (use --force to replace it)";
    case FIM_ERR_BASELINE:
        return "invalid baseline";
    case FIM_ERR_SIGNATURE:
        return "invalid signature";
    case FIM_ERR_KEY:
        return "not a valid Ed25519 key of this kind in PEM form";
    case FIM_ERR_KEY_EXPOSED:
        return "other users can read this secret (restrict the permissions of the file)";
    case FIM_ERR_PASSPHRASE:
        return "wrong passphrase";
    case FIM_ERR_TOO_LARGE:
        return "too large";
    case FIM_ERR_INTERRUPTED:
        return "interrupted";
    }
    return "unknown error";
}

int fim_status_exit_code(fim_status status) {
    switch (status) {
    case FIM_OK:
        return FIM_EXIT_OK;
    case FIM_ERR_USAGE:
    case FIM_ERR_EXISTS:
        return FIM_EXIT_USAGE;
    case FIM_ERR_BASELINE:
        return FIM_EXIT_BASELINE;
    case FIM_ERR_SIGNATURE:
    case FIM_ERR_PASSPHRASE:
        return FIM_EXIT_SIGNATURE;
    default:
        return FIM_EXIT_IO;
    }
}

int fim_exit_code_worst(int a, int b) {
    if (a == FIM_EXIT_USAGE || b == FIM_EXIT_USAGE) {
        return FIM_EXIT_USAGE;
    }
    return a > b ? a : b;
}

bool fim_status_is_skip(fim_status status) {
    return status == FIM_ERR_OFFLINE || status == FIM_ERR_PSEUDO_FS;
}

bool fim_status_is_change(fim_status status) {
    return status == FIM_ERR_CHANGED || status == FIM_ERR_MAY_HAVE_CHANGED;
}
