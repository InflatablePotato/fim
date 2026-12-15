/* SPDX-License-Identifier: Apache-2.0 */
#ifdef __linux__
#define _GNU_SOURCE /* renameat2 and O_PATH */
#endif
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
#include <membership.h>
#include <sys/acl.h>
#include <sys/attr.h>
#include <sys/param.h>
#endif
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/magic.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#endif

#include "core/interrupt.h"
#include "crypto/random.h"
#include "crypto/sign.h"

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

#ifdef __linux__
#define FIM_CONFIGFS_MAGIC 0x62656570 /* not in linux/magic.h */
#endif

/*
 * The kernel or the firmware generates the content of these files when they are read, so a digest
 * means nothing. Reading some of them has side effects: trace_pipe in tracefs consumes the trace.
 * Asking about an open file, not a path, also covers followed links and mounts of single files.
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
    case TRACEFS_MAGIC:
    case SECURITYFS_MAGIC:
    case FIM_CONFIGFS_MAGIC:
    case BPF_FS_MAGIC:
    case PSTOREFS_MAGIC:
    case EFIVARFS_MAGIC:
        return FIM_ERR_PSEUDO_FS;
    default:
        return FIM_OK;
    }
#else
    (void)fd;
    return FIM_OK;
#endif
}

/*
 * Checks a file before it is opened, because on these filesystems opening can fail (bpf) or have an
 * effect of its own. O_PATH finds the file without opening it. A failure here is left for the real
 * open to report; that also checks again, in case the file is replaced in between.
 */
static bool is_pseudo_file(int dir, const char *name, bool follow_symlinks) {
#ifdef __linux__
    int fd;
    do {
        fd = openat(dir, name, O_PATH | O_CLOEXEC | (follow_symlinks ? 0 : O_NOFOLLOW));
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return false;
    }
    bool is_pseudo = check_filesystem(fd) == FIM_ERR_PSEUDO_FS;
    (void)close(fd); /* only a reference, so nothing can be lost */
    return is_pseudo;
#else
    (void)dir;
    (void)name;
    (void)follow_symlinks;
    return false;
#endif
}

static void free_xattrs(fim_node *node) {
    for (size_t i = 0; i < node->xattr_count; i++) {
        free(node->xattrs[i].value);
    }
    free(node->xattrs);
    node->xattrs = NULL;
    node->xattr_count = 0;
    node->has_xattrs = false;
}

#ifdef __linux__
static const char *const xattr_names[] = {"security.capability"}; /* in ascending order */

/* Reads one attribute of an open file. Leaves errno set if it returns -1. */
static ssize_t read_xattr(int fd, const char *name, unsigned char **value) {
    enum { MOST = 65536 }; /* XATTR_SIZE_MAX of the kernel */
    for (size_t capacity = 256; capacity <= MOST; capacity *= 2) {
        unsigned char *buffer = malloc(capacity);
        if (buffer == NULL) {
            errno = ENOMEM;
            return -1;
        }
        ssize_t size = fgetxattr(fd, name, buffer, capacity);
        if (size >= 0) {
            *value = buffer;
            return size;
        }
        int error = errno;
        free(buffer);
        errno = error;
        if (error != ERANGE) { /* otherwise try again with more room */
            return -1;
        }
    }
    return -1;
}
#endif

/*
 * Reads the attributes through the content handle, so that they belong to the file that is hashed.
 * Setting one later moves the change time, which is compared after hashing.
 */
static fim_status read_xattrs(int fd, fim_node *node) {
#ifdef __linux__
    size_t count = sizeof xattr_names / sizeof xattr_names[0];
    node->xattrs = calloc(count, sizeof *node->xattrs);
    if (node->xattrs == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    node->has_xattrs = true;
    for (size_t i = 0; i < count; i++) {
        unsigned char *value = NULL;
        ssize_t size = read_xattr(fd, xattr_names[i], &value);
        if (size >= 0) {
            node->xattrs[node->xattr_count++] =
                (fim_node_xattr){.name = xattr_names[i], .value = value, .size = (size_t)size};
        } else if (errno == ENOTSUP) { /* the filesystem has none, so nothing is known */
            free_xattrs(node);
            return FIM_OK;
        } else if (errno != ENODATA) { /* that one means that it is not set */
            fim_status status = status_from_errno(errno);
            free_xattrs(node);
            return status;
        }
    }
#else
    (void)fd;
    (void)node;
#endif
    return FIM_OK;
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

    if (node->metadata.type == FIM_TYPE_REGULAR && is_pseudo_file(dir, name, node->followed_link)) {
        return FIM_ERR_PSEUDO_FS;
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
            if (status == FIM_OK && options->read_xattrs) {
                status = read_xattrs(fd, node);
            }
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
    free_xattrs(node);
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

fim_status fim_fs_list_streams(const fim_node *node, fim_stream_list *list) {
    (void)node;
    *list = (fim_stream_list){0};
    return FIM_OK;
}

void fim_fs_stream_list_free(fim_stream_list *list) {
    (void)list; /* always empty */
}

fim_status fim_fs_open_stream(const fim_node *node, const char *name, fim_node *stream) {
    (void)node;
    (void)name;
    *stream = (fim_node){.handle = -1};
    return FIM_ERR_NOT_FOUND;
}

#ifdef __APPLE__
/*
 * Whether an entry of an access control list gives someone what group or other bits in the mode
 * would, or lets them change who may.
 */
static bool grants_access(acl_entry_t entry, bool *grants) {
    acl_tag_t tag;
    acl_permset_t permissions;
    if (acl_get_tag_type(entry, &tag) != 0 || acl_get_permset(entry, &permissions) != 0) {
        return false;
    }
    *grants = false;
    if (tag != ACL_EXTENDED_ALLOW) {
        return true;
    }
    /* What the mode would show, and changing the permissions or the owner. */
    static const acl_perm_t risky[] = {ACL_READ_DATA, ACL_WRITE_DATA,     ACL_APPEND_DATA,
                                       ACL_EXECUTE,   ACL_WRITE_SECURITY, ACL_CHANGE_OWNER};
    for (size_t i = 0; i < sizeof risky / sizeof risky[0]; i++) {
        int found = acl_get_perm_np(permissions, risky[i]);
        if (found < 0) {
            return false;
        }
        *grants = *grants || found == 1;
    }
    return true;
}

/* Whether an entry names the owner of the file or the current user, and no group. */
static bool is_owner_entry(acl_entry_t entry, uid_t owner, bool *is_owner) {
    guid_t *who = acl_get_qualifier(entry);
    if (who == NULL) {
        return false;
    }
    id_t id;
    int type;
    *is_owner = mbr_uuid_to_id(who->g_guid, &id, &type) == 0 && type == ID_TYPE_UID &&
                (id == owner || id == geteuid());
    (void)acl_free(who);
    return true;
}

/*
 * The mode does not tell everything on macOS: an access control list can let others read the file
 * (chmod +a). Each entry that allows reading, writing or running it, or changing the permissions
 * or the owner, must name the owner or the current user.
 */
static fim_status check_acl(int fd, uid_t owner) {
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (acl == NULL) {
        return errno == ENOENT ? FIM_OK : status_from_errno(errno); /* ENOENT: there is none */
    }
    fim_status status = FIM_OK;
    acl_entry_t entry;
    for (int which = ACL_FIRST_ENTRY; status == FIM_OK && acl_get_entry(acl, which, &entry) == 0;
         which = ACL_NEXT_ENTRY) {
        bool grants = false;
        bool is_owner = false;
        if (!grants_access(entry, &grants) ||
            (grants && !is_owner_entry(entry, owner, &is_owner))) {
            status = status_from_errno(errno);
        } else if (grants && !is_owner) {
            status = FIM_ERR_KEY_EXPOSED;
        }
    }
    (void)acl_free(acl);
    return status;
}
#endif

fim_status fim_fs_check_private(const fim_node *node) {
    struct stat info;
    if (fstat((int)node->handle, &info) != 0) {
        return status_from_errno(errno);
    }
    if ((info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        return FIM_ERR_KEY_EXPOSED;
    }
#ifdef __APPLE__
    return check_acl((int)node->handle, info.st_uid);
#else
    return FIM_OK;
#endif
}

struct fim_output {
    fim_node directory;
    char *name;
    bool replace;
    bool is_public;
};

/* Splits a path into the directory to open, which the caller frees, and the name of the file. */
static fim_status split_path(const char *path, char **directory, const char **name) {
    const char *slash = strrchr(path, '/');
    *name = slash == NULL ? path : slash + 1;
    if (**name == '\0' || strcmp(*name, ".") == 0 || strcmp(*name, "..") == 0) {
        return path[0] == '\0' ? FIM_ERR_NOT_FOUND : FIM_ERR_IS_DIRECTORY;
    }
    /* Keeps the slash, so that "/file" gives "/". */
    *directory = slash == NULL ? strdup(".") : strndup(path, (size_t)(*name - path));
    return *directory == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
}

static fim_status create_temporary(int dir, char name[32], int *fd) {
    uint64_t number;
    fim_status status = fim_random_bytes(&number, sizeof number);
    if (status != FIM_OK) {
        return status;
    }
    (void)snprintf(name, 32, ".fim-%016llx.tmp", (unsigned long long)number);
    do {
        *fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    } while (*fd < 0 && errno == EINTR);
    return *fd < 0 ? status_from_errno(errno) : FIM_OK;
}

/* Replaces output->name, which exists, with the name as it is stored in the directory. */
static fim_status use_stored_name(fim_output *output) {
#ifdef __APPLE__
    struct attrlist wanted = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_NAME};
    struct {
        uint32_t size;
        attrreference_t name; /* says where in this structure the text is */
        char text[1024];
    } result;
    if (getattrlistat((int)output->directory.handle, output->name, &wanted, &result, sizeof result,
                      FSOPT_NOFOLLOW) != 0) {
        return status_from_errno(errno);
    }
    char *name = strdup((const char *)&result.name + result.name.attr_dataoffset);
    if (name == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    free(output->name);
    output->name = name;
#else
    (void)output; /* names are compared exactly */
#endif
    return FIM_OK;
}

static fim_status check_output(fim_output *output) {
    int dir = (int)output->directory.handle;
    if (output->directory.metadata.type != FIM_TYPE_DIRECTORY) {
        return FIM_ERR_NOT_FOUND;
    }
    struct stat info;
    if (fstatat(dir, output->name, &info, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISDIR(info.st_mode)) {
            return FIM_ERR_IS_DIRECTORY;
        }
        if (!S_ISREG(info.st_mode) && !S_ISLNK(info.st_mode)) {
            return FIM_ERR_SPECIAL_FILE; /* replacing /dev/null would break the system */
        }
        if (!output->replace) {
            return FIM_ERR_EXISTS;
        }
        fim_status status = use_stored_name(output);
        if (status != FIM_OK) {
            return status;
        }
    } else if (errno != ENOENT) {
        return status_from_errno(errno);
    }
    /* Better to find out now than after hashing for hours. */
    char name[32];
    int fd;
    fim_status status = create_temporary(dir, name, &fd);
    if (status == FIM_OK) {
        (void)close(fd);
        status = unlinkat(dir, name, 0) == 0 ? FIM_OK : status_from_errno(errno);
    }
    return status;
}

fim_status fim_output_open(const char *path, bool replace, fim_output_access access,
                           fim_output **output) {
    *output = NULL;
    char *directory = NULL;
    const char *name;
    fim_status status = split_path(path, &directory, &name);
    if (status != FIM_OK) {
        return status;
    }
    fim_output *result = calloc(1, sizeof *result);
    if (result == NULL) {
        free(directory);
        return FIM_ERR_NO_MEMORY;
    }
    result->replace = replace;
    result->is_public = access == FIM_OUTPUT_PUBLIC;
    result->name = strdup(name);
    status = result->name == NULL
                 ? FIM_ERR_NO_MEMORY
                 : fim_fs_open_at(NULL, directory, &(fim_open_options){.follow_symlinks = true},
                                  &result->directory);
    free(directory);
    if (status == FIM_OK) {
        status = check_output(result);
    }
    if (status != FIM_OK) {
        fim_output_close(result);
        return status;
    }
    *output = result;
    return FIM_OK;
}

const fim_node *fim_output_directory(const fim_output *output) {
    return &output->directory;
}

fim_status fim_output_name(const fim_output *output, char **name) {
    *name = strdup(output->name);
    return *name == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
}

static fim_status write_all(int fd, const unsigned char *data, size_t size) {
    while (size > 0) {
        /* macOS rejects requests of 2 GiB or more. */
        size_t request = size < (size_t)1 << 30 ? size : (size_t)1 << 30;
        ssize_t written = write(fd, data, request);
        if (written < 0 && errno != EINTR) {
            return status_from_errno(errno);
        }
        if (written > 0) {
            data += written;
            size -= (size_t)written;
        }
    }
    return FIM_OK;
}

static fim_status flush_to_disk(int fd) {
#ifdef __APPLE__
    /* On macOS, fsync leaves the data in the cache of the drive. Not every filesystem has this. */
    if (fcntl(fd, F_FULLFSYNC) == 0) {
        return FIM_OK;
    }
#endif
    int result;
    do {
        result = fsync(fd);
    } while (result != 0 && errno == EINTR);
    return result == 0 ? FIM_OK : status_from_errno(errno);
}

/* Renames without ever replacing an existing file, even one that appears at this moment. */
static int rename_new(int dir, const char *from, const char *to) {
#if defined(__APPLE__)
    if (renameatx_np(dir, from, dir, to, RENAME_EXCL) == 0) {
        return 0;
    }
    if (errno == EEXIST) {
        return -1;
    }
#elif defined(RENAME_NOREPLACE)
    if (renameat2(dir, from, dir, to, RENAME_NOREPLACE) == 0) {
        return 0;
    }
    if (errno == EEXIST) {
        return -1;
    }
#endif
    /* Some filesystems lack that, but have links, which do not replace anything either. */
    return linkat(dir, from, dir, to, 0) == 0 ? unlinkat(dir, from, 0) : -1;
}

fim_status fim_output_commit(fim_output *output, const void *data, size_t size) {
    int dir = (int)output->directory.handle;
    char name[32];
    int fd;
    fim_status status = create_temporary(dir, name, &fd);
    if (status != FIM_OK) {
        return status;
    }
    status = write_all(fd, data, size);
    if (status == FIM_OK && output->is_public) {
        /* A filesystem such as FAT can refuse. The file is then only less readable than wanted. */
        (void)fchmod(fd, 0644);
    }
    if (status == FIM_OK) {
        status = flush_to_disk(fd);
    }
    if (close(fd) != 0 && errno != EINTR && status == FIM_OK) {
        status = status_from_errno(errno);
    }
    if (status == FIM_OK) {
        int result = output->replace ? renameat(dir, name, dir, output->name)
                                     : rename_new(dir, name, output->name);
        if (result != 0) {
            status = errno == EEXIST ? FIM_ERR_EXISTS : status_from_errno(errno);
        }
    }
    if (status != FIM_OK) {
        (void)unlinkat(dir, name, 0); /* the first error is the useful one */
        return status;
    }
    /* Makes the new name durable. The file is complete either way, and not every filesystem can. */
    (void)fsync(dir);
    return FIM_OK;
}

void fim_output_close(fim_output *output) {
    if (output == NULL) {
        return;
    }
    (void)fim_fs_close(&output->directory); /* only a directory, so nothing can be lost */
    free(output->name);
    free(output);
}

fim_platform fim_fs_platform(void) {
#ifdef __APPLE__
    return FIM_PLATFORM_MACOS;
#else
    return FIM_PLATFORM_LINUX;
#endif
}

const char *const *fim_fs_xattr_names(size_t *count) {
#ifdef __linux__
    *count = sizeof xattr_names / sizeof xattr_names[0];
    return xattr_names;
#else
    *count = 0;
    return NULL;
#endif
}

fim_status fim_fs_host_name(char **name) {
    char buffer[256] = "";
    if (gethostname(buffer, sizeof buffer - 1) != 0) {
        *name = NULL;
        return status_from_errno(errno);
    }
    *name = strdup(buffer); /* the buffer always keeps its last terminator */
    return *name == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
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

bool fim_fs_is_terminal(FILE *stream) {
    int fd = fileno(stream);
    const char *type = getenv("TERM");
    return fd >= 0 && isatty(fd) == 1 && type != NULL && strcmp(type, "dumb") != 0;
}

bool fim_fs_has_environment(const char *name) {
    const char *value = getenv(name);
    return value != NULL && value[0] != '\0';
}

fim_status fim_fs_environment(const char *name, char **value) {
    *value = NULL;
    const char *found = getenv(name);
    if (found == NULL) {
        return FIM_ERR_NOT_FOUND;
    }
    *value = strdup(found);
    return *value == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
}

/* Waits until a byte can be read. poll does not work with /dev/tty on macOS. */
static fim_status wait_for_input(int fd) {
    for (;;) {
        if (fim_interrupted()) {
            return FIM_ERR_INTERRUPTED;
        }
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(fd, &readable);
        struct timeval timeout = {.tv_usec = 100000}; /* a signal can arrive just before the call */
        int ready = select(fd + 1, &readable, NULL, NULL, &timeout);
        if (ready > 0) {
            return FIM_OK;
        }
        if (ready < 0 && errno != EINTR) {
            return FIM_ERR_IO;
        }
    }
}

/* The terminal hands over whole lines. The end of the input also ends the line. */
static fim_status read_line(int fd, char *buffer, size_t capacity, size_t *size) {
    for (;;) {
        fim_status status = wait_for_input(fd);
        if (status != FIM_OK) {
            return status;
        }
        char c;
        ssize_t count = read(fd, &c, 1);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return FIM_ERR_IO;
        }
        if (count == 0 || c == '\n') {
            buffer[*size] = '\0';
            return FIM_OK;
        }
        if (*size + 1 == capacity) {
            return FIM_ERR_TOO_LARGE;
        }
        buffer[(*size)++] = c;
    }
}

static fim_status write_text(int fd, const char *text) {
    size_t left = strlen(text);
    while (left > 0) {
        ssize_t count = write(fd, text, left);
        if (count < 0 && errno != EINTR) {
            return FIM_ERR_IO;
        }
        if (count > 0) {
            text += count;
            left -= (size_t)count;
        }
    }
    return FIM_OK;
}

fim_status fim_fs_read_secret(const char *prompt, char *buffer, size_t capacity, size_t *size) {
    *size = 0;
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        return FIM_ERR_NOT_FOUND;
    }
    struct termios before;
    if (fd >= FD_SETSIZE || tcgetattr(fd, &before) != 0) {
        (void)close(fd);
        return FIM_ERR_IO;
    }
    struct termios silent = before;
    silent.c_lflag &= ~(tcflag_t)(ECHO | ECHONL);
    silent.c_lflag |= ICANON | ISIG;
    /* Ctrl-Z would leave the terminal to the shell without echo. */
    silent.c_cc[VSUSP] = _POSIX_VDISABLE;
    fim_status status = tcsetattr(fd, TCSAFLUSH, &silent) == 0 ? FIM_OK : FIM_ERR_IO;
    if (status == FIM_OK) {
        status = write_text(fd, prompt);
    }
    if (status == FIM_OK) {
        status = read_line(fd, buffer, capacity, size);
    }
    /* This also throws away the rest of a line that was too long. */
    if (tcsetattr(fd, TCSAFLUSH, &before) != 0 && status == FIM_OK) {
        status = FIM_ERR_IO;
    }
    (void)write_text(fd, "\n"); /* only for looks, like the line end that was not shown */
    (void)close(fd);
    if (status != FIM_OK) {
        fim_secret_clear(buffer, capacity);
        *size = 0;
    }
    return status;
}

fim_status fim_fs_set_binary_stdout(void) {
    return FIM_OK;
}

void fim_fs_args_free(int argc, char **argv) {
    (void)argc;
    (void)argv;
}
