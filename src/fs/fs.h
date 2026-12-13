#ifndef FIM_FS_FS_H
#define FIM_FS_FS_H

/*
 * The only platform boundary. fs_posix.c and fs_win32.c implement this interface; nothing else
 * may contain platform-specific code. All paths are UTF-8 on Windows and raw bytes on POSIX.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/status.h"

typedef struct {
    intptr_t handle;
} fim_file;

/*
 * Opens a regular file for reading. The type is checked on the open handle, never by path, and
 * anything other than a regular file is closed again without being read. If follow_symlinks is
 * false and the final path component is a link, returns FIM_ERR_IS_SYMLINK.
 */
fim_status fim_fs_open(const char *path, bool follow_symlinks, fim_file *file);

/* Reads up to size bytes. Success with *bytes_read == 0 means end of file. */
fim_status fim_fs_read(fim_file *file, void *buffer, size_t size, size_t *bytes_read);

fim_status fim_fs_close(fim_file *file);

/*
 * Returns the stored target of a symbolic link, for display only. *target is NULL if path is not
 * a link; otherwise the caller frees it.
 */
fim_status fim_fs_read_link(const char *path, char **target);

/*
 * Replaces main's arguments with a form usable as paths by this interface (UTF-8 on Windows,
 * unchanged elsewhere). On success, release them with fim_fs_args_free.
 */
fim_status fim_fs_args_init(int *argc, char ***argv);
void fim_fs_args_free(int argc, char **argv);

#endif
