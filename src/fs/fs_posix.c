#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#ifdef __APPLE__
#define _DARWIN_C_SOURCE /* _POSIX_C_SOURCE alone hides O_NOFOLLOW on macOS */
#endif

#include "fs/fs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static fim_status status_from_errno(int error) {
    switch (error) {
    case ENOENT:
    case ENOTDIR:
        return FIM_ERR_NOT_FOUND;
    case EACCES:
    case EPERM:
        return FIM_ERR_PERMISSION;
    case ELOOP:
        return FIM_ERR_SYMLINK_LOOP;
    case ENAMETOOLONG:
        return FIM_ERR_NAME_TOO_LONG;
    case ENOMEM:
        return FIM_ERR_NO_MEMORY;
    case ENXIO: /* open() on a socket; macOS reports EOPNOTSUPP */
    case EOPNOTSUPP:
        return FIM_ERR_SPECIAL_FILE;
    default:
        return FIM_ERR_IO;
    }
}

fim_status fim_fs_open(const char *path, bool follow_symlinks, fim_file *file) {
    /* O_NONBLOCK stops a FIFO from blocking the open; it has no effect on regular files. */
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    if (!follow_symlinks) {
        flags |= O_NOFOLLOW;
    }

    int fd;
    do {
        fd = open(path, flags);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        int error = errno;
        char byte;
        /* O_NOFOLLOW also reports ELOOP for a loop in a parent directory. This lookup only
         * chooses the message: the open has already failed. */
        if (error == ELOOP && !follow_symlinks && readlink(path, &byte, 1) >= 0) {
            return FIM_ERR_IS_SYMLINK;
        }
        return status_from_errno(error);
    }

    struct stat info;
    fim_status status = FIM_OK;
    if (fstat(fd, &info) != 0) {
        status = status_from_errno(errno);
    } else if (S_ISDIR(info.st_mode)) {
        status = FIM_ERR_IS_DIRECTORY;
    } else if (!S_ISREG(info.st_mode)) {
        status = FIM_ERR_SPECIAL_FILE;
    }
    if (status != FIM_OK) {
        (void)close(fd); /* nothing was read; the first error is the useful one */
        return status;
    }

    file->handle = fd;
    return FIM_OK;
}

fim_status fim_fs_read(fim_file *file, void *buffer, size_t size, size_t *bytes_read) {
    ssize_t count;
    do {
        count = read((int)file->handle, buffer, size);
    } while (count < 0 && errno == EINTR);

    if (count < 0) {
        *bytes_read = 0;
        return status_from_errno(errno);
    }
    *bytes_read = (size_t)count;
    return FIM_OK;
}

fim_status fim_fs_close(fim_file *file) {
    int result = close((int)file->handle);
    file->handle = -1;
    /* After EINTR the descriptor is already released; retrying could close someone else's. */
    return result == 0 || errno == EINTR ? FIM_OK : status_from_errno(errno);
}

fim_status fim_fs_read_link(const char *path, char **target) {
    *target = NULL;

    for (size_t capacity = 256; capacity <= (size_t)1 << 20; capacity *= 2) {
        char *buffer = malloc(capacity);
        if (buffer == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        ssize_t length = readlink(path, buffer, capacity);
        if (length < 0) {
            int error = errno;
            free(buffer);
            return error == EINVAL ? FIM_OK : status_from_errno(error);
        }
        if ((size_t)length < capacity) {
            buffer[length] = '\0';
            *target = buffer;
            return FIM_OK;
        }
        free(buffer); /* possibly truncated: try again with more room */
    }
    return FIM_ERR_NAME_TOO_LONG;
}

fim_status fim_fs_args_init(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    return FIM_OK;
}

void fim_fs_args_free(int argc, char **argv) {
    (void)argc;
    (void)argv;
}
