/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_BASELINE_BASELINE_H
#define FIM_BASELINE_BASELINE_H

/* Baseline format v1, spec section 6: its form in memory, and conversion from and to JSON. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/status.h"
#include "crypto/digest.h"
#include "fs/fs.h"

typedef enum { FIM_ENTRY_OK, FIM_ENTRY_ERROR, FIM_ENTRY_SKIPPED } fim_entry_status;

typedef enum { FIM_SKIP_PLACEHOLDER, FIM_SKIP_PSEUDO_FS, FIM_SKIP_COUNT } fim_skip_reason;

/* Windows attributes that are recorded. */
enum { FIM_WIN_READONLY = 1, FIM_WIN_HIDDEN = 2, FIM_WIN_SYSTEM = 4 };

/* Limit of the length of the name of an extended attribute in bytes, as on Linux. */
enum { FIM_XATTR_NAME_MAX = 255 };

typedef struct {
    char *name;
    char *value; /* as base64, which has only one spelling for each value */
} fim_xattr;

/* An alternate data stream of a file or directory on Windows. */
typedef struct {
    char *name; /* without the ":" before and the ":$DATA" after it, in the internal form */
    uint64_t size;
    char *hash;
} fim_stream;

/* What is known about one object. A field that is absent is NULL or has its has_ flag clear. */
typedef struct {
    char *path; /* relative to the root, in the internal form of core/path.h */
    fim_file_type type;
    fim_entry_status status;
    fim_status error;       /* set if status is FIM_ENTRY_ERROR */
    fim_skip_reason reason; /* set if status is FIM_ENTRY_SKIPPED */
    bool has_size;
    uint64_t size;
    bool has_mtime;
    int64_t mtime_ns;
    bool has_mode; /* mode, uid and gid */
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    bool has_nlink;
    uint64_t nlink;
    bool has_win_attrs;
    unsigned win_attrs; /* FIM_WIN_ flags */
    char *owner_sid;
    char *link_target; /* the text of a link, or the resolved path of one that was followed */
    char *hash;        /* "<algorithm>:<hex>" */
    bool has_xattrs;   /* the object was asked for attributes; those that it has follow */
    fim_xattr *xattrs; /* in strictly ascending order of their names */
    size_t xattr_count;
    bool has_streams;    /* the object was asked for streams; those that it has follow */
    fim_stream *streams; /* in strictly ascending order of the bytes of their names */
    size_t stream_count;
} fim_entry;

typedef struct {
    char **exclude;
    size_t exclude_count;
    bool exclude_icase;
    bool follow_symlinks;
    bool cross_mounts;
    bool include_offline;
    uint32_t max_depth;   /* 0 means no limit */
    char **exclude_files; /* paths that are excluded only where they are regular files */
    size_t exclude_file_count;
    char **xattr_names; /* the attributes that were collected, in strictly ascending order */
    size_t xattr_name_count;
} fim_baseline_options;

/* The types that are counted separately. Everything else, also "unknown", is FIM_COUNT_OTHER. */
typedef enum {
    FIM_COUNT_REGULAR,
    FIM_COUNT_DIRECTORY,
    FIM_COUNT_SYMLINK,
    FIM_COUNT_OTHER,
    FIM_COUNT_TYPES
} fim_count_type;

typedef struct {
    uint64_t types[FIM_COUNT_TYPES]; /* all entries */
    uint64_t ok;                     /* all entries again, by status */
    uint64_t errors;
    uint64_t skipped[FIM_SKIP_COUNT];
    uint64_t hashed; /* entries with a hash; not in the file */
} fim_baseline_counts;

typedef struct {
    char *fim_version;
    char *id;
    char *created;
    char *host;
    fim_platform platform;
    char *root;
    fim_algorithm algorithm;
    fim_baseline_options options;
    fim_baseline_counts counts; /* always match the entries */
    fim_entry *entries;         /* in strictly ascending order of the bytes of their paths */
    size_t entry_count;
    size_t entry_capacity;
} fim_baseline;

/* Moves *entry to the end of the list, or on failure frees it. The caller keeps the order. */
fim_status fim_baseline_append(fim_baseline *baseline, fim_entry *entry);

void fim_entry_free(fim_entry *entry);

/* Forgets the streams and that the object was asked for them. */
void fim_entry_free_streams(fim_entry *entry);

/* On success the caller calls fim_entry_free. */
fim_status fim_entry_copy(const fim_entry *entry, fim_entry *copy);

/* Frees everything the baseline owns, but not the structure. Accepts a zeroed one. */
void fim_baseline_free(fim_baseline *baseline);

/* Duplicates a string. */
fim_status fim_copy_text(const char *text, char **copy);

/* Names used in the format. The functions that search return false if there is no such name. */
const char *fim_type_name(fim_file_type type);
bool fim_type_from_name(const char *name, fim_file_type *type);
extern const char *const fim_count_type_names[FIM_COUNT_TYPES];
const char *fim_platform_name(fim_platform platform);
bool fim_platform_from_name(const char *name, fim_platform *platform);
const char *fim_skip_reason_name(fim_skip_reason reason);
bool fim_skip_reason_from_name(const char *name, fim_skip_reason *reason);
/* Errors without a name of their own are written as "EIO". */
const char *fim_error_name(fim_status error);
bool fim_error_from_name(const char *name, fim_status *error);
extern const char *const fim_win_attr_names[3]; /* in the order of the FIM_WIN_ flags */

/* Converts to JSON. The caller frees *text. */
fim_status fim_baseline_write(const fim_baseline *baseline, char **text, size_t *size);

typedef struct {
    const char *message;
    size_t entry; /* the position of the entry in question, counted from 1, or 0 */
} fim_baseline_error;

/*
 * Parses untrusted JSON and checks every field. Returns FIM_ERR_BASELINE with *error filled in, or
 * FIM_ERR_NO_MEMORY. On success the caller calls fim_baseline_free.
 */
fim_status fim_baseline_parse(const char *data, size_t size, fim_baseline *baseline,
                              fim_baseline_error *error);

#endif
