/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_FS_FS_H
#define FIM_FS_FS_H

/*
 * The only platform boundary. fs_posix.c and fs_win32.c implement this interface; nothing else
 * may contain platform-specific code. Paths and names have the internal form that core/path.h
 * describes.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "core/status.h"

typedef enum {
    FIM_TYPE_UNKNOWN, /* could not be examined */
    FIM_TYPE_REGULAR,
    FIM_TYPE_DIRECTORY,
    FIM_TYPE_SYMLINK, /* also Windows junctions and other reparse points that act as links */
    FIM_TYPE_FIFO,
    FIM_TYPE_SOCKET,
    FIM_TYPE_CHAR_DEVICE,
    FIM_TYPE_BLOCK_DEVICE,
    FIM_TYPE_OTHER,
    FIM_TYPE_COUNT
} fim_file_type;

typedef enum {
    FIM_PLATFORM_LINUX,
    FIM_PLATFORM_WINDOWS,
    FIM_PLATFORM_MACOS,
    FIM_PLATFORM_COUNT
} fim_platform;

typedef struct {
    int64_t seconds; /* since 1970-01-01 UTC */
    uint32_t nanoseconds;
} fim_time;

enum { FIM_SID_TEXT_SIZE = 192 }; /* a Windows security identifier as text has up to 184 */

typedef struct {
    fim_file_type type;
    uint64_t volume;
    uint64_t file_id[2]; /* with volume, identifies the object */
    uint64_t size;
    uint64_t link_count;
    fim_time modified;
    fim_time changed; /* last change to content or metadata; programs cannot set it directly */

    /* Fields that some platforms do not have are never invented. */
    bool has_mode; /* mode, uid and gid */
    uint32_t mode; /* permission bits including setuid, setgid and sticky */
    uint32_t uid;
    uint32_t gid;
    bool has_attributes;
    uint32_t attributes;               /* Windows file attributes */
    char owner_sid[FIM_SID_TEXT_SIZE]; /* Windows, set by fim_fs_open_at if requested; or "" */
} fim_metadata;

typedef struct {
    bool follow_symlinks;
    bool include_offline; /* read files whose content the system must fetch first (Windows) */
    bool read_owner;      /* also set metadata.owner_sid (Windows) */
    bool read_xattrs; /* also read the attributes of regular files that fim_fs_xattr_names lists */
} fim_open_options;

typedef struct {
    const char *name; /* a constant */
    unsigned char *value;
    size_t size;
} fim_node_xattr;

/* An object that has been classified and, if it is a regular file or directory, opened. */
typedef struct {
    intptr_t handle;
    bool is_open;
    bool followed_link;     /* the name is a link, and this is its destination */
    fim_metadata metadata;  /* read from the handle if is_open */
    char *link_target;      /* text of a link that was not followed; NULL if it has none */
    bool writers_allowed;   /* Windows: another program had the file open for writing */
    bool was_offline;       /* reading the file makes the system fetch its content */
    bool has_xattrs;        /* it was asked for its attributes; clear if it cannot have any */
    fim_node_xattr *xattrs; /* those that are set, sorted by name */
    size_t xattr_count;
} fim_node;

/*
 * Classifies an object and opens it if it is a regular file or a directory. Links that are not
 * followed and special files are never opened. parent is an open directory and name one of its
 * entries; or parent is NULL and name is any path.
 *
 * The object is looked up once to find its type and again to open it. If the opened object is not
 * the one that was classified, returns FIM_ERR_CHANGED. A cloud placeholder is not opened for
 * reading unless options->include_offline is set; the result is then FIM_ERR_OFFLINE. A regular
 * file on a Linux pseudo-filesystem (proc, sysfs, tracefs and others, spec section 5.2) is not
 * opened either: FIM_ERR_PSEUDO_FS.
 *
 * Attributes are read through the handle that the content is read from. If that fails, opening
 * fails, unless the filesystem does not support them: then node->has_xattrs is clear.
 *
 * On failure the node is not open and needs no fim_fs_close. If the object could be examined before
 * the failure, node->metadata describes it; otherwise its type is FIM_TYPE_UNKNOWN.
 *
 * On Windows nobody can write to, rename or delete a file while the node is open, unless
 * node->writers_allowed is set. On success the caller calls fim_fs_close.
 */
fim_status fim_fs_open_at(const fim_node *parent, const char *name, const fim_open_options *options,
                          fim_node *node);

/* Reads up to size bytes of a file. Success with *bytes_read == 0 means end of file. */
fim_status fim_fs_read(fim_node *node, void *buffer, size_t size, size_t *bytes_read);

/* Reads current metadata from the open handle. */
fim_status fim_fs_metadata(const fim_node *node, fim_metadata *metadata);

/*
 * Returns the absolute path of the object that the open handle refers to, for display. *path is
 * NULL if the system cannot tell. Returns FIM_ERR_CHANGED if that name has been deleted. The
 * caller frees *path.
 */
fim_status fim_fs_handle_path(const fim_node *node, char **path);

/* Releases the node, which need not be open. */
fim_status fim_fs_close(fim_node *node);

typedef struct {
    char *name;
    bool is_directory; /* as fim_fs_open_at would classify it; false if it cannot tell */
    bool is_offline;   /* a cloud placeholder; some can be recognised only before opening them */
    uint64_t size;     /* this and the next are set only for a placeholder */
    fim_time modified;
} fim_dir_entry;

typedef struct {
    fim_dir_entry *entries;
    size_t count;
} fim_dir_list;

/*
 * Lists an open directory through its handle, in no particular order and without "." and "..".
 * On success the caller frees the list with fim_fs_list_free.
 */
fim_status fim_fs_list(const fim_node *directory, bool follow_symlinks, fim_dir_list *list);
void fim_fs_list_free(fim_dir_list *list);

typedef struct {
    char *name; /* without the ":" before and the ":$DATA" after it */
    uint64_t size;
} fim_stream_info;

/* The alternate data streams of a file or directory, in ascending order of the bytes of the names.
 */
typedef struct {
    bool supported; /* clear if the system or the filesystem has no streams; then the list is empty
                     */
    fim_stream_info *items;
    size_t count;
} fim_stream_list;

/* Lists the streams of an open file or directory. On success the caller frees the list. */
fim_status fim_fs_list_streams(const fim_node *node, fim_stream_list *list);
void fim_fs_stream_list_free(fim_stream_list *list);

/*
 * Opens a stream of an open file or directory for reading, relative to its handle. Nobody can write
 * to the stream while it is open, unless stream->writers_allowed is set. On success the caller
 * calls fim_fs_close.
 */
fim_status fim_fs_open_stream(const fim_node *node, const char *name, fim_node *stream);

/*
 * Checks through the handle of an open file that only its owner, the current user and the
 * administrators of the system can read it, and returns FIM_ERR_KEY_EXPOSED if not.
 */
fim_status fim_fs_check_private(const fim_node *node);

/*
 * Writing a new file so that other programs see all of it or nothing. fim_output_open looks up the
 * directory once and checks that a file can be created there. It returns FIM_ERR_EXISTS if path
 * exists and replace is not set. On success the caller calls fim_output_close.
 *
 * If path names an existing file in another spelling, such as "A" for "a" where case does not
 * matter, the file keeps the name that it has.
 *
 * Nobody but the owner can read the file before it is complete.
 */
typedef struct fim_output fim_output;

/* Who can read a new file. On Windows, the last two inherit the permissions of the directory. */
typedef enum {
    FIM_OUTPUT_PRIVATE,  /* only the owner, on every platform */
    FIM_OUTPUT_BASELINE, /* on POSIX only the owner */
    FIM_OUTPUT_PUBLIC    /* on POSIX everyone (mode 644), whatever the umask is */
} fim_output_access;

fim_status fim_output_open(const char *path, bool replace, fim_output_access access,
                           fim_output **output);

/* The open directory that will contain the file. */
const fim_node *fim_output_directory(const fim_output *output);

/* The name that the file will have in that directory. The caller frees *name. */
fim_status fim_output_name(const fim_output *output, char **name);

/*
 * Writes data to a temporary file, flushes it to the disk and gives it its name. If that fails, a
 * file that already had the name is unchanged and nothing is left behind. Returns FIM_ERR_EXISTS if
 * such a file has appeared since fim_output_open and replace was not set.
 */
fim_status fim_output_commit(fim_output *output, const void *data, size_t size);

/* Accepts NULL. */
void fim_output_close(fim_output *output);

fim_platform fim_fs_platform(void);

/* The extended attributes that FIM reads on this platform, in ascending order. */
const char *const *fim_fs_xattr_names(size_t *count);

/* The name of this computer. The caller frees *name. */
fim_status fim_fs_host_name(char **name);

/*
 * Prepares the process and replaces main's arguments with a form usable as paths by this
 * interface. On success, release the arguments with fim_fs_args_free.
 */
fim_status fim_fs_init(int *argc, char ***argv);
void fim_fs_args_free(int argc, char **argv);

/* Tells whether a standard stream is a terminal that can show colours, and makes it do so. */
bool fim_fs_is_terminal(FILE *stream);

/* Tells whether an environment variable is set and not empty. */
bool fim_fs_has_environment(const char *name);

/*
 * Copies the value of an environment variable. Returns FIM_ERR_NOT_FOUND if it is not set. The
 * caller frees *value.
 */
fim_status fim_fs_environment(const char *name, char **value);

/*
 * Prints prompt on the terminal, wherever the standard streams lead, and reads one line from it
 * without showing it. The line end is left out. Returns FIM_ERR_NOT_FOUND if there is no terminal,
 * and FIM_ERR_TOO_LARGE if the line does not fit with its terminator. The terminal is always put
 * back as it was. On failure the buffer holds nothing secret.
 */
fim_status fim_fs_read_secret(const char *prompt, char *buffer, size_t capacity, size_t *size);

/* Stops Windows from changing line ends on standard output, before anything is written to it. */
fim_status fim_fs_set_binary_stdout(void);

#endif
