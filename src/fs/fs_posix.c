#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#ifdef __APPLE__
#define _DARWIN_C_SOURCE /* _POSIX_C_SOURCE alone hides O_NOFOLLOW, F_GETPATH and OPEN_MAX */
#endif

#include "fs/fs.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <sys/param.h>
#endif
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/magic.h>
#include <sys/vfs.h>
#endif

static fim_status status_from_errno(int error) {
    switch (error) {
    case ENOENT:
    case ENOTDIR:
        return FIM_ERR_NOT_FOUND;
    case EACCES:
    case EPERM:
        return FIM_ERR_PERMISSION;
    case EAGAIN: /* opening a leased file with O_NONBLOCK */
        return FIM_ERR_IN_USE;
    case ELOOP:
        return FIM_ERR_SYMLINK_LOOP;
    case ENAMETOOLONG:
        return FIM_ERR_NAME_TOO_LONG;
    case EMFILE:
    case ENFILE:
        return FIM_ERR_TOO_MANY_OPEN;
    case ENOMEM:
        return FIM_ERR_NO_MEMORY;
    default:
        return FIM_ERR_IO;
    }
}

static fim_file_type type_from_mode(mode_t mode) {
    if (S_ISREG(mode)) {
        return FIM_TYPE_REGULAR;
    }
    if (S_ISDIR(mode)) {
        return FIM_TYPE_DIRECTORY;
    }
    if (S_ISLNK(mode)) {
        return FIM_TYPE_SYMLINK;
    }
    if (S_ISFIFO(mode)) {
        return FIM_TYPE_FIFO;
    }
    if (S_ISSOCK(mode)) {
        return FIM_TYPE_SOCKET;
    }
    if (S_ISCHR(mode)) {
        return FIM_TYPE_CHAR_DEVICE;
    }
    if (S_ISBLK(mode)) {
        return FIM_TYPE_BLOCK_DEVICE;
    }
    return FIM_TYPE_OTHER;
}

static fim_time time_from_timespec(struct timespec time) {
    return (fim_time){.seconds = (int64_t)time.tv_sec, .nanoseconds = (uint32_t)time.tv_nsec};
}

static fim_metadata metadata_from_stat(const struct stat *info) {
#ifdef __APPLE__
    struct timespec modified = info->st_mtimespec;
    struct timespec changed = info->st_ctimespec;
#else
    struct timespec modified = info->st_mtim;
    struct timespec changed = info->st_ctim;
#endif
    return (fim_metadata){
        .type = type_from_mode(info->st_mode),
        .volume = (uint64_t)info->st_dev,
        .file_id = {(uint64_t)info->st_ino, 0},
        .size = (uint64_t)info->st_size,
        .link_count = (uint64_t)info->st_nlink,
        .modified = time_from_timespec(modified),
        .changed = time_from_timespec(changed),
        .has_mode = true,
        .mode = (uint32_t)(info->st_mode & 07777),
        .uid = (uint32_t)info->st_uid,
        .gid = (uint32_t)info->st_gid,
    };
}

static int parent_fd(const fim_node *parent) {
    return parent == NULL ? AT_FDCWD : (int)parent->handle;
}

/* Looks at a name without opening it. *is_link tells whether the name itself is a link. */
static fim_status probe(int dir, const char *name, bool follow_symlinks, struct stat *info,
                        bool *is_link) {
    if (fstatat(dir, name, info, AT_SYMLINK_NOFOLLOW) != 0) {
        return status_from_errno(errno);
    }
    *is_link = S_ISLNK(info->st_mode);
    if (*is_link && follow_symlinks && fstatat(dir, name, info, 0) != 0) {
        return status_from_errno(errno);
    }
    return FIM_OK;
}

static fim_status read_link(int dir, const char *name, char **target) {
    for (size_t capacity = 256; capacity <= (size_t)1 << 20; capacity *= 2) {
        char *buffer = malloc(capacity);
        if (buffer == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        ssize_t length = readlinkat(dir, name, buffer, capacity);
        if (length < 0) {
            int error = errno;
            free(buffer);
            /* EINVAL: no longer a link. */
            return error == EINVAL ? FIM_ERR_CHANGED : status_from_errno(error);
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

static bool same_object(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           (a->st_mode & S_IFMT) == (b->st_mode & S_IFMT);
}

/*
 * The kernel generates the content of these files when they are read, so a digest means nothing.
 * Asking about the open file, not a path, also covers followed links and mounts of single files.
 */
static fim_status check_filesystem(int fd) {
#ifdef __linux__
    struct statfs info;
    int result;
    do {
        result = fstatfs(fd, &info);
    } while (result != 0 && errno == EINTR);
    if (result != 0) {
        return status_from_errno(errno);
    }
    switch ((uint32_t)info.f_type) { /* its type differs between architectures */
    case PROC_SUPER_MAGIC:
    case SYSFS_MAGIC:
    case DEBUGFS_MAGIC:
    case CGROUP_SUPER_MAGIC:
    case CGROUP2_SUPER_MAGIC:
        return FIM_ERR_PSEUDO_FS;
    default:
        return FIM_OK;
    }
#else
    (void)fd;
    return FIM_OK;
#endif
}

fim_status fim_fs_open_at(const fim_node *parent, const char *name, const fim_open_options *options,
                          fim_node *node) {
    *node = (fim_node){.handle = -1};

    int dir = parent_fd(parent);
    struct stat expected;
    bool is_link;
    fim_status status = probe(dir, name, options->follow_symlinks, &expected, &is_link);
    if (status != FIM_OK) {
        return status;
    }
    node->followed_link = is_link && options->follow_symlinks;
    node->metadata = metadata_from_stat(&expected);
    if (node->metadata.type == FIM_TYPE_SYMLINK) {
        return read_link(dir, name, &node->link_target);
    }
    if (node->metadata.type != FIM_TYPE_REGULAR && node->metadata.type != FIM_TYPE_DIRECTORY) {
        return FIM_OK;
    }

    /* If a FIFO or terminal takes the file's place now, O_NONBLOCK and O_NOCTTY make opening it
     * harmless, and the comparison below rejects it. Neither affects files and directories. */
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    if (!node->followed_link) {
        flags |= O_NOFOLLOW;
    }
    int fd;
    do {
        fd = openat(dir, name, flags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        /* A link, socket or driverless device has replaced the object since the probe. */
        bool replaced = errno == ELOOP || errno == ENXIO || errno == EOPNOTSUPP;
        return replaced ? FIM_ERR_CHANGED : status_from_errno(errno);
    }

    struct stat actual;
    if (fstat(fd, &actual) != 0) {
        status = status_from_errno(errno);
    } else if (!same_object(&expected, &actual)) {
        status = FIM_ERR_CHANGED;
    } else {
        node->metadata = metadata_from_stat(&actual);
        if (node->metadata.type == FIM_TYPE_REGULAR) {
            status = check_filesystem(fd);
        }
    }
    if (status != FIM_OK) {
        (void)close(fd); /* nothing was read; the first error is the useful one */
        return status;
    }
    node->handle = fd;
    node->is_open = true;
    return FIM_OK;
}

fim_status fim_fs_read(fim_node *node, void *buffer, size_t size, size_t *bytes_read) {
    ssize_t count;
    do {
        count = read((int)node->handle, buffer, size);
    } while (count < 0 && errno == EINTR);

    if (count < 0) {
        *bytes_read = 0;
        return status_from_errno(errno);
    }
    *bytes_read = (size_t)count;
    return FIM_OK;
}

fim_status fim_fs_metadata(const fim_node *node, fim_metadata *metadata) {
    struct stat info;
    if (fstat((int)node->handle, &info) != 0) {
        return status_from_errno(errno);
    }
    *metadata = metadata_from_stat(&info);
    return FIM_OK;
}

#ifdef __APPLE__

fim_status fim_fs_handle_path(const fim_node *node, char **path) {
    *path = NULL;
    char *buffer = malloc(MAXPATHLEN);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    if (fcntl((int)node->handle, F_GETPATH, buffer) != 0) {
        int error = errno;
        free(buffer);
        return error == ENOENT ? FIM_ERR_CHANGED : FIM_OK;
    }
    *path = buffer;
    return FIM_OK;
}

#else

/* Linux marks a deleted name, but a file can also really be called "x (deleted)". */
static bool is_deleted_name(const char *path, int fd) {
    static const char suffix[] = " (deleted)";
    size_t length = strlen(path);
    size_t suffix_length = sizeof suffix - 1;
    if (length < suffix_length || strcmp(path + length - suffix_length, suffix) != 0) {
        return false;
    }
    struct stat named;
    struct stat open_file;
    return lstat(path, &named) != 0 || fstat(fd, &open_file) != 0 ||
           !same_object(&named, &open_file);
}

fim_status fim_fs_handle_path(const fim_node *node, char **path) {
    *path = NULL;
    char link[64];
    (void)snprintf(link, sizeof link, "/proc/self/fd/%d", (int)node->handle);

    char *target = NULL;
    fim_status status = read_link(AT_FDCWD, link, &target);
    if (status == FIM_ERR_NO_MEMORY) {
        return status;
    }
    /* Without /proc, or if the file is outside a chroot, the path is unknown. */
    if (status != FIM_OK || target[0] != '/') {
        free(target);
        return FIM_OK;
    }
    if (is_deleted_name(target, (int)node->handle)) {
        free(target);
        return FIM_ERR_CHANGED;
    }
    *path = target;
    return FIM_OK;
}

#endif

fim_status fim_fs_close(fim_node *node) {
    free(node->link_target);
    node->link_target = NULL;
    if (!node->is_open) {
        return FIM_OK;
    }
    int result = close((int)node->handle);
    node->handle = -1;
    node->is_open = false;
    /* After EINTR the descriptor is already released; retrying could close someone else's. */
    return result == 0 || errno == EINTR ? FIM_OK : status_from_errno(errno);
}

static fim_status append_entry(fim_dir_list *list, size_t *capacity, const char *name) {
    if (list->count == *capacity) {
        size_t grown = *capacity == 0 ? 64 : *capacity * 2;
        if (grown > SIZE_MAX / sizeof *list->entries) {
            return FIM_ERR_NO_MEMORY;
        }
        fim_dir_entry *entries = realloc(list->entries, grown * sizeof *entries);
        if (entries == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        list->entries = entries;
        *capacity = grown;
    }
    char *copy = strdup(name);
    if (copy == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    list->entries[list->count++] = (fim_dir_entry){.name = copy};
    return FIM_OK;
}

static fim_status read_names(DIR *stream, fim_dir_list *list) {
    size_t capacity = 0;
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(stream);
        if (entry == NULL) {
            return errno == 0 ? FIM_OK : status_from_errno(errno);
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        fim_status status = append_entry(list, &capacity, entry->d_name);
        if (status != FIM_OK) {
            return status;
        }
    }
}

fim_status fim_fs_list(const fim_node *directory, bool follow_symlinks, fim_dir_list *list) {
    *list = (fim_dir_list){0};

    /* closedir also closes the descriptor, so give it a copy. The two share one position. */
    int fd = fcntl((int)directory->handle, F_DUPFD_CLOEXEC, 0);
    if (fd < 0) {
        return status_from_errno(errno);
    }
    DIR *stream = fdopendir(fd);
    if (stream == NULL) {
        fim_status status = status_from_errno(errno);
        (void)close(fd);
        return status;
    }
    rewinddir(stream);
    fim_status status = read_names(stream, list);
    if (closedir(stream) != 0 && status == FIM_OK) {
        status = status_from_errno(errno);
    }
    if (status != FIM_OK) {
        fim_fs_list_free(list);
        return status;
    }

    for (size_t i = 0; i < list->count; i++) {
        struct stat info;
        bool is_link;
        list->entries[i].is_directory = probe((int)directory->handle, list->entries[i].name,
                                              follow_symlinks, &info, &is_link) == FIM_OK &&
                                        S_ISDIR(info.st_mode);
    }
    return FIM_OK;
}

void fim_fs_list_free(fim_dir_list *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->entries[i].name);
    }
    free(list->entries);
    *list = (fim_dir_list){0};
}

/*
 * Traversal holds one descriptor per directory level, and the default soft limit (256 on macOS)
 * is lower than legal trees are deep. Failure is harmless: deeper directories report an error.
 */
static void raise_open_file_limit(void) {
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        return;
    }
    rlim_t wanted = limit.rlim_max;
#ifdef __APPLE__
    if (wanted > OPEN_MAX) { /* macOS rejects more than this, whatever the hard limit says */
        wanted = OPEN_MAX;
    }
#endif
    if (limit.rlim_cur < wanted) {
        limit.rlim_cur = wanted;
        (void)setrlimit(RLIMIT_NOFILE, &limit);
    }
}

fim_status fim_fs_init(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    raise_open_file_limit();
    return FIM_OK;
}

void fim_fs_args_free(int argc, char **argv) {
    (void)argc;
    (void)argv;
}
