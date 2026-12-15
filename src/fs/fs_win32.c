/* SPDX-License-Identifier: Apache-2.0 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "fs/fs.h"

#include <fcntl.h>
#include <io.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include <windows.h>

#include <aclapi.h>
#include <crtdbg.h>
#include <sddl.h>
#include <shellapi.h>
#include <winioctl.h>
#include <winternl.h>

#include "core/path.h"
#include "crypto/random.h"
#include "crypto/sign.h"

/* A file whose content is not stored locally, so that reading it starts a download. Windows shows
 * RECALL_ON_OPEN only in directory listings. SetFileAttributes cannot set these. */
#define RECALL_ATTRIBUTES (FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)

#define SHARE_ALL (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

/* NTSTATUS values that ntstatus.h defines; it cannot be included together with windows.h. */
#define NT_DELETE_PENDING 0xC0000056UL
#define NT_FILE_IS_A_DIRECTORY 0xC00000BAUL
#define NT_NOT_A_DIRECTORY 0xC0000103UL

/* Reparse tags that some SDK versions lack. */
#define TAG_AF_UNIX 0x80000023UL
#define TAG_WSL_FIFO 0x80000024UL
#define TAG_WSL_CHAR_DEVICE 0x80000025UL
#define TAG_WSL_BLOCK_DEVICE 0x80000026UL
#define TAG_CLOUD 0x9000001AUL
#define TAG_CLOUD_VARIANTS 0x0000F000UL

static bool is_cloud_tag(DWORD tag) {
    return (tag & ~TAG_CLOUD_VARIANTS) == TAG_CLOUD;
}

/*
 * Whether the content of an object is not stored locally. FILE_ATTRIBUTE_OFFLINE counts only with
 * the reparse tag of a cloud file: whoever can write to a file can set that attribute (attrib +O),
 * and FIM would then not read the file, so that a change could hide behind it. reparse_tag is
 * ignored if the object is not a reparse point.
 */
static bool is_remote(DWORD attributes, DWORD reparse_tag) {
    if ((attributes & RECALL_ATTRIBUTES) != 0) {
        return true;
    }
    return (attributes & FILE_ATTRIBUTE_OFFLINE) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && is_cloud_tag(reparse_tag);
}

static fim_status status_from_win32(DWORD error) {
    switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
    case ERROR_INVALID_DRIVE:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:
    case ERROR_DIRECTORY:
        return FIM_ERR_NOT_FOUND;
    case ERROR_ACCESS_DENIED:
        return FIM_ERR_PERMISSION;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return FIM_ERR_IN_USE;
    case ERROR_CANT_RESOLVE_FILENAME:
        return FIM_ERR_SYMLINK_LOOP;
    case ERROR_FILENAME_EXCED_RANGE:
        return FIM_ERR_NAME_TOO_LONG;
    case ERROR_TOO_MANY_OPEN_FILES:
        return FIM_ERR_TOO_MANY_OPEN;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return FIM_ERR_NO_MEMORY;
    default:
        return FIM_ERR_IO;
    }
}

static fim_status to_wide(const char *text, wchar_t **wide, size_t *length) {
    uint16_t *units;
    fim_status status = fim_path_to_utf16(text, &units, length);
    *wide = (wchar_t *)units;
    return status;
}

static fim_status from_wide(const wchar_t *wide, size_t length, char **text) {
    return fim_path_from_utf16((const uint16_t *)wide, length, text);
}

/*
 * Makes a command-line path absolute and gives it the prefix that lifts the MAX_PATH limit. The
 * prefix also turns off all other interpretation, so GetFullPathNameW must come first.
 */
static fim_status to_long_path(const char *path, wchar_t **long_path) {
    static const wchar_t prefix[] = L"\\\\?\\";
    static const wchar_t unc_prefix[] = L"\\\\?\\UNC\\";
    enum { PREFIX_ROOM = sizeof unc_prefix / sizeof unc_prefix[0] };
    *long_path = NULL;

    wchar_t *wide;
    size_t length;
    fim_status status = to_wide(path, &wide, &length);
    if (status != FIM_OK) {
        return status;
    }
    if (length == 0) {
        free(wide);
        return FIM_ERR_NOT_FOUND;
    }

    DWORD size = GetFullPathNameW(wide, 0, NULL, NULL);
    if (size == 0) {
        status = status_from_win32(GetLastError());
        free(wide);
        return status;
    }
    wchar_t *buffer = calloc((size_t)size + PREFIX_ROOM, sizeof *buffer);
    if (buffer == NULL) {
        free(wide);
        return FIM_ERR_NO_MEMORY;
    }
    wchar_t *full = buffer + PREFIX_ROOM;
    DWORD written = GetFullPathNameW(wide, size, full, NULL);
    free(wide);
    if (written == 0 || written >= size) {
        free(buffer);
        return FIM_ERR_IO;
    }

    const wchar_t *added = prefix;
    const wchar_t *rest = full;
    if (wcsncmp(full, L"\\\\?\\", 4) == 0 || wcsncmp(full, L"\\\\.\\", 4) == 0) {
        added = L""; /* already prefixed, or a device such as NUL */
    } else if (wcsncmp(full, L"\\\\", 2) == 0) {
        added = unc_prefix;
        rest = full + 2;
    }
    size_t added_length = wcslen(added);
    memcpy(buffer, added, added_length * sizeof *buffer);
    memmove(buffer + added_length, rest, (wcslen(rest) + 1) * sizeof *buffer);
    *long_path = buffer;
    return FIM_OK;
}

typedef enum {
    OPEN_PROBE,       /* attributes only */
    OPEN_OWNER,       /* security information only */
    OPEN_FILE,        /* content, while nobody can write to, rename or delete the file */
    OPEN_FILE_SHARED, /* content, whatever others do */
    OPEN_DIRECTORY
} open_purpose;

static bool is_file_purpose(open_purpose purpose) {
    return purpose == OPEN_FILE || purpose == OPEN_FILE_SHARED;
}

static DWORD share_mode_for(open_purpose purpose) {
    return purpose == OPEN_FILE ? FILE_SHARE_READ : SHARE_ALL;
}

static DWORD access_for(open_purpose purpose) {
    switch (purpose) {
    case OPEN_FILE:
    case OPEN_FILE_SHARED:
        return FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    case OPEN_DIRECTORY:
        return FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    case OPEN_OWNER:
        return READ_CONTROL | SYNCHRONIZE;
    default:
        return FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    }
}

static fim_status open_path(const wchar_t *path, open_purpose purpose, bool follow_symlinks,
                            HANDLE *handle) {
    /* CreateFileW opens directories only with FILE_FLAG_BACKUP_SEMANTICS. File content never needs
     * it, so it is not used there; see disable_backup_privilege. */
    DWORD flags = is_file_purpose(purpose) ? FILE_FLAG_SEQUENTIAL_SCAN : FILE_FLAG_BACKUP_SEMANTICS;
    if (!follow_symlinks) {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    *handle = CreateFileW(path, access_for(purpose), share_mode_for(purpose), NULL, OPEN_EXISTING,
                          flags, NULL);
    return *handle == INVALID_HANDLE_VALUE ? status_from_win32(GetLastError()) : FIM_OK;
}

/*
 * Opens an entry relative to its open parent directory. No path is looked up again, so replacing a
 * parent directory cannot redirect FIM. Win32 has no function for this: NtCreateFile is the Windows
 * equivalent of openat.
 */
static fim_status open_child(HANDLE parent, const wchar_t *name, size_t length,
                             open_purpose purpose, bool follow_symlinks, HANDLE *handle) {
    *handle = INVALID_HANDLE_VALUE;
    if (length > (size_t)USHRT_MAX / sizeof(wchar_t)) {
        return FIM_ERR_NAME_TOO_LONG;
    }
    UNICODE_STRING object_name;
    object_name.Buffer = (wchar_t *)name;
    object_name.Length = (USHORT)(length * sizeof(wchar_t));
    object_name.MaximumLength = object_name.Length;

    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &object_name, 0, parent, NULL);

    ULONG options = FILE_SYNCHRONOUS_IO_NONALERT;
    if (is_file_purpose(purpose)) {
        options |= FILE_NON_DIRECTORY_FILE | FILE_SEQUENTIAL_ONLY;
    } else if (purpose == OPEN_DIRECTORY) {
        options |= FILE_DIRECTORY_FILE;
    }
    if (!follow_symlinks) {
        options |= FILE_OPEN_REPARSE_POINT;
    }

    IO_STATUS_BLOCK io_status;
    HANDLE opened = NULL;
    NTSTATUS result = NtCreateFile(&opened, access_for(purpose), &attributes, &io_status, NULL, 0,
                                   share_mode_for(purpose), FILE_OPEN, options, NULL, 0);
    if (result >= 0) {
        *handle = opened;
        return FIM_OK;
    }
    switch ((ULONG)result) {
    case NT_DELETE_PENDING:
        return FIM_ERR_NOT_FOUND;
    case NT_FILE_IS_A_DIRECTORY:
    case NT_NOT_A_DIRECTORY:
        return FIM_ERR_CHANGED; /* not what the probe found */
    default:
        return status_from_win32(RtlNtStatusToDosError(result));
    }
}

/* A name to look up, either as an entry of an open directory or as a path. */
typedef struct {
    HANDLE parent; /* NULL for a path */
    wchar_t *text;
    size_t length;
} lookup;

static fim_status lookup_init(const fim_node *parent, const char *name, lookup *target) {
    *target = (lookup){0};
    if (parent == NULL) {
        return to_long_path(name, &target->text);
    }
    target->parent = (HANDLE)parent->handle;
    return to_wide(name, &target->text, &target->length);
}

static fim_status lookup_open(const lookup *target, open_purpose purpose, bool follow_symlinks,
                              HANDLE *handle) {
    return target->parent == NULL ? open_path(target->text, purpose, follow_symlinks, handle)
                                  : open_child(target->parent, target->text, target->length,
                                               purpose, follow_symlinks, handle);
}

static fim_status classify_reparse_point(DWORD tag, DWORD attributes, fim_file_type *type) {
    switch (tag) {
    case TAG_AF_UNIX:
        *type = FIM_TYPE_SOCKET;
        return FIM_OK;
    case TAG_WSL_FIFO:
        *type = FIM_TYPE_FIFO;
        return FIM_OK;
    case TAG_WSL_CHAR_DEVICE:
        *type = FIM_TYPE_CHAR_DEVICE;
        return FIM_OK;
    case TAG_WSL_BLOCK_DEVICE:
        *type = FIM_TYPE_BLOCK_DEVICE;
        return FIM_OK;
    default:
        break;
    }
    if (IsReparseTagNameSurrogate(tag)) {
        *type = FIM_TYPE_SYMLINK;
        return FIM_OK;
    }
    if (is_cloud_tag(tag)) {
        /* OneDrive and similar: ordinary content that the system fetches when it is read. */
        *type =
            (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ? FIM_TYPE_DIRECTORY : FIM_TYPE_REGULAR;
        return FIM_OK;
    }
    /* Real content that FIM would read incorrectly, for example a deduplicated file. */
    return FIM_ERR_UNSUPPORTED_REPARSE;
}

static fim_status classify(HANDLE handle, DWORD attributes, fim_file_type *type) {
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        FILE_ATTRIBUTE_TAG_INFO info;
        if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof info)) {
            return status_from_win32(GetLastError());
        }
        return classify_reparse_point(info.ReparseTag, attributes, type);
    }
    *type = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ? FIM_TYPE_DIRECTORY : FIM_TYPE_REGULAR;
    return FIM_OK;
}

/* Converts 100 ns intervals since 1601-01-01. */
static fim_time time_from_ticks(LONGLONG ticks) {
    const LONGLONG ticks_per_second = 10000000;
    const LONGLONG epoch_difference = 11644473600;
    LONGLONG seconds = ticks / ticks_per_second;
    LONGLONG rest = ticks % ticks_per_second;
    if (rest < 0) {
        rest += ticks_per_second;
        seconds--;
    }
    return (fim_time){.seconds = seconds - epoch_difference, .nanoseconds = (uint32_t)rest * 100};
}

static fim_status read_metadata(HANDLE handle, fim_metadata *metadata) {
    *metadata = (fim_metadata){0};
    switch (GetFileType(handle)) {
    case FILE_TYPE_DISK:
        break;
    case FILE_TYPE_CHAR:
        metadata->type = FIM_TYPE_CHAR_DEVICE;
        return FIM_OK;
    case FILE_TYPE_PIPE:
        metadata->type = FIM_TYPE_FIFO;
        return FIM_OK;
    default:
        metadata->type = FIM_TYPE_OTHER;
        return FIM_OK;
    }

    BY_HANDLE_FILE_INFORMATION info;
    FILE_BASIC_INFO times;
    if (!GetFileInformationByHandle(handle, &info) ||
        !GetFileInformationByHandleEx(handle, FileBasicInfo, &times, sizeof times)) {
        return status_from_win32(GetLastError());
    }
    fim_status status = classify(handle, info.dwFileAttributes, &metadata->type);
    if (status != FIM_OK) {
        return status;
    }

    metadata->volume = info.dwVolumeSerialNumber;
    metadata->file_id[0] = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
    FILE_ID_INFO id;
    /* ReFS needs all 128 bits; other filesystems may not support this query. */
    if (GetFileInformationByHandleEx(handle, FileIdInfo, &id, sizeof id)) {
        metadata->volume = id.VolumeSerialNumber;
        memcpy(metadata->file_id, &id.FileId, sizeof metadata->file_id);
    }
    metadata->size = ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    metadata->link_count = info.nNumberOfLinks;
    metadata->modified = time_from_ticks(times.LastWriteTime.QuadPart);
    metadata->changed = time_from_ticks(times.ChangeTime.QuadPart);
    metadata->has_attributes = true;
    metadata->attributes = info.dwFileAttributes;
    return FIM_OK;
}

static size_t read_u16(const unsigned char *data) {
    return (size_t)data[0] | ((size_t)data[1] << 8);
}

/*
 * Extracts the target from a raw REPARSE_DATA_BUFFER, whose definition is only in the driver kit:
 *   0 tag (u32), 4 data length (u16), 6 reserved,
 *   8 substitute offset, 10 substitute length, 12 print offset, 14 print length (u16, bytes),
 *   16 flags (u32, symbolic links only), then the UTF-16 names.
 */
static fim_status parse_reparse_target(const unsigned char *data, size_t size, char **target) {
    DWORD tag;
    if (size < sizeof tag) {
        return FIM_ERR_IO;
    }
    memcpy(&tag, data, sizeof tag);

    size_t names;
    if (tag == IO_REPARSE_TAG_SYMLINK) {
        names = 20;
    } else if (tag == IO_REPARSE_TAG_MOUNT_POINT) {
        names = 16;
    } else {
        return FIM_OK; /* a link of a kind whose target FIM cannot read */
    }
    if (size < names) {
        return FIM_ERR_IO;
    }

    size_t offset = read_u16(data + 12);
    size_t length = read_u16(data + 14);
    if (length == 0) { /* the print name is optional */
        offset = read_u16(data + 8);
        length = read_u16(data + 10);
    }
    if (length % sizeof(wchar_t) != 0 || offset + length > size - names) {
        return FIM_ERR_IO;
    }

    wchar_t *wide = calloc(length / sizeof(wchar_t) + 1, sizeof *wide);
    if (wide == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    memcpy(wide, data + names + offset, length);
    fim_status status = from_wide(wide, length / sizeof(wchar_t), target);
    free(wide);
    return status;
}

static fim_status read_link(HANDLE handle, char **target) {
    unsigned char *data = malloc(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
    if (data == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    DWORD size = 0;
    fim_status status;
    if (DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, NULL, 0, data,
                        MAXIMUM_REPARSE_DATA_BUFFER_SIZE, &size, NULL)) {
        status = parse_reparse_target(data, size, target);
    } else {
        DWORD error = GetLastError();
        status = error == ERROR_NOT_A_REPARSE_POINT ? FIM_ERR_CHANGED : status_from_win32(error);
    }
    free(data);
    return status;
}

/*
 * Reads the owner of an open object. The right to do so is separate from the right to read, so this
 * uses a second handle and is allowed to fail: the owner is then unknown.
 */
static void read_owner(HANDLE object, char owner[FIM_SID_TEXT_SIZE]) {
    HANDLE handle;
    /* An empty name relative to an object is the object itself. */
    if (open_child(object, L"", 0, OPEN_OWNER, false, &handle) != FIM_OK) {
        return;
    }
    PSID sid = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &sid, NULL, NULL, NULL,
                        &descriptor) == ERROR_SUCCESS) {
        wchar_t *text;
        if (sid != NULL && ConvertSidToStringSidW(sid, &text)) {
            size_t length = wcslen(text); /* only ASCII characters */
            for (size_t i = 0; length < FIM_SID_TEXT_SIZE && i <= length; i++) {
                owner[i] = (char)text[i];
            }
            (void)LocalFree(text);
        }
        (void)LocalFree(descriptor);
    }
    (void)CloseHandle(handle);
}

/*
 * is_remote for an object that read_metadata has described. The only reparse points that it
 * accepts as regular files or directories are cloud files.
 */
static bool metadata_is_remote(const fim_metadata *metadata) {
    bool cloud = metadata->type == FIM_TYPE_REGULAR || metadata->type == FIM_TYPE_DIRECTORY;
    return is_remote(metadata->attributes, cloud ? TAG_CLOUD : 0);
}

/* A cloud placeholder that will not be read is left alone, because any open could fetch it. */
static void add_owner(HANDLE handle, const fim_open_options *options, fim_metadata *metadata) {
    bool leave = !options->include_offline && metadata_is_remote(metadata);
    if (options->read_owner && !leave) {
        read_owner(handle, metadata->owner_sid);
    }
}

/*
 * Looks at a name through a handle that cannot read content. *is_link tells whether the name
 * itself is a link. link_target may be NULL; otherwise it receives the text of a link that is not
 * followed. The owner is read here and not after opening, because that can fail.
 */
static fim_status probe(const lookup *target, const fim_open_options *options,
                        fim_metadata *metadata, bool *is_link, char **link_target) {
    bool follow_symlinks = options->follow_symlinks;
    HANDLE handle;
    fim_status status = lookup_open(target, OPEN_PROBE, false, &handle);
    if (status != FIM_OK) {
        return status;
    }
    status = read_metadata(handle, metadata);
    *is_link = status == FIM_OK && metadata->type == FIM_TYPE_SYMLINK;
    if (*is_link && !follow_symlinks && link_target != NULL) {
        status = read_link(handle, link_target);
    }
    if (status == FIM_OK && !(*is_link && follow_symlinks)) {
        add_owner(handle, options, metadata);
    }
    (void)CloseHandle(handle);
    if (!*is_link || !follow_symlinks) {
        return status;
    }

    *metadata = (fim_metadata){0}; /* what the link leads to is still unknown */
    status = lookup_open(target, OPEN_PROBE, true, &handle);
    if (status == FIM_OK) {
        status = read_metadata(handle, metadata);
        if (status == FIM_OK) {
            add_owner(handle, options, metadata);
        }
        (void)CloseHandle(handle);
    }
    return status;
}

static bool same_object(const fim_metadata *a, const fim_metadata *b) {
    return a->type == b->type && a->volume == b->volume && a->file_id[0] == b->file_id[0] &&
           a->file_id[1] == b->file_id[1];
}

static fim_status open_content(const lookup *target, fim_node *node) {
    open_purpose purpose = node->metadata.type == FIM_TYPE_DIRECTORY ? OPEN_DIRECTORY : OPEN_FILE;
    /* A regular file or directory that is also a reparse point is a cloud placeholder. The system
     * fetches its content only for a normal open. If a link has taken its place, the comparison
     * below rejects what it leads to. */
    bool follow =
        node->followed_link || (node->metadata.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    HANDLE handle;
    fim_status status = lookup_open(target, purpose, follow, &handle);
    if (status == FIM_ERR_IN_USE && purpose == OPEN_FILE) {
        node->writers_allowed = true;
        status = lookup_open(target, OPEN_FILE_SHARED, follow, &handle);
    }
    if (status != FIM_OK) {
        return status;
    }
    fim_metadata actual;
    status = read_metadata(handle, &actual);
    if (status == FIM_OK && !same_object(&node->metadata, &actual)) {
        status = FIM_ERR_CHANGED;
    }
    if (status != FIM_OK) {
        (void)CloseHandle(handle); /* nothing was read; the first error is the useful one */
        return status;
    }
    memcpy(actual.owner_sid, node->metadata.owner_sid, sizeof actual.owner_sid);
    node->metadata = actual;
    node->handle = (intptr_t)handle;
    node->is_open = true;
    return FIM_OK;
}

static bool is_offline_file(DWORD attributes, DWORD reparse_tag) {
    bool is_link =
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && IsReparseTagNameSurrogate(reparse_tag);
    return is_remote(attributes, reparse_tag) && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           !is_link;
}

/*
 * Looks at a command-line path in its directory's listing, the only place where some placeholders
 * can be recognised. fim_fs_list does this for the entries of a tree. A path that cannot be listed,
 * such as a drive, is not a placeholder.
 */
static bool is_listed_offline(const wchar_t *long_path) {
    size_t prefix = wcsncmp(long_path, L"\\\\?\\", 4) == 0 ? 4 : 0;
    if (wcspbrk(long_path + prefix, L"*?") != NULL) {
        return false; /* never a name, but it would match others */
    }
    WIN32_FIND_DATAW found;
    HANDLE search =
        FindFirstFileExW(long_path, FindExInfoBasic, &found, FindExSearchNameMatch, NULL, 0);
    if (search == INVALID_HANDLE_VALUE) {
        return false;
    }
    (void)FindClose(search);
    return is_offline_file(found.dwFileAttributes, found.dwReserved0);
}

fim_status fim_fs_open_at(const fim_node *parent, const char *name, const fim_open_options *options,
                          fim_node *node) {
    *node = (fim_node){.handle = (intptr_t)INVALID_HANDLE_VALUE};

    lookup target;
    fim_status status = lookup_init(parent, name, &target);
    if (status != FIM_OK) {
        return status;
    }
    if (parent == NULL && !options->include_offline && is_listed_offline(target.text)) {
        free(target.text);
        return FIM_ERR_OFFLINE;
    }
    bool is_link;
    status = probe(&target, options, &node->metadata, &is_link, &node->link_target);
    if (status == FIM_OK && node->metadata.type == FIM_TYPE_REGULAR) {
        node->was_offline = metadata_is_remote(&node->metadata);
        if (node->was_offline && !options->include_offline) {
            status = FIM_ERR_OFFLINE;
        }
    }
    if (status == FIM_OK) {
        node->followed_link = is_link && options->follow_symlinks;
        if (node->metadata.type == FIM_TYPE_REGULAR || node->metadata.type == FIM_TYPE_DIRECTORY) {
            status = open_content(&target, node);
        }
    }
    free(target.text);
    if (status != FIM_OK) {
        (void)fim_fs_close(node); /* keeps node->metadata; the first error is the useful one */
    }
    return status;
}

fim_status fim_fs_read(fim_node *node, void *buffer, size_t size, size_t *bytes_read) {
    DWORD request = size > MAXDWORD ? MAXDWORD : (DWORD)size;
    DWORD count = 0;
    *bytes_read = 0;
    if (!ReadFile((HANDLE)node->handle, buffer, request, &count, NULL)) {
        DWORD error = GetLastError();
        return error == ERROR_HANDLE_EOF ? FIM_OK : status_from_win32(error);
    }
    *bytes_read = count;
    return FIM_OK;
}

fim_status fim_fs_metadata(const fim_node *node, fim_metadata *metadata) {
    return read_metadata((HANDLE)node->handle, metadata);
}

/* Returns NULL with *status set to FIM_OK if the system cannot provide this kind of name. */
static wchar_t *final_path(HANDLE handle, DWORD flags, fim_status *status) {
    *status = FIM_OK;
    DWORD size = GetFinalPathNameByHandleW(handle, NULL, 0, flags);
    while (size > 0) {
        wchar_t *buffer = calloc((size_t)size + 1, sizeof *buffer);
        if (buffer == NULL) {
            *status = FIM_ERR_NO_MEMORY;
            return NULL;
        }
        DWORD length = GetFinalPathNameByHandleW(handle, buffer, size + 1, flags);
        if (length > 0 && length <= size) {
            return buffer;
        }
        free(buffer);
        size = length; /* renamed to something longer, or failed */
    }
    return NULL;
}

fim_status fim_fs_handle_path(const fim_node *node, char **path) {
    *path = NULL;
    HANDLE handle = (HANDLE)node->handle;

    FILE_STANDARD_INFO info;
    if (GetFileInformationByHandleEx(handle, FileStandardInfo, &info, sizeof info) &&
        (info.DeletePending || info.NumberOfLinks == 0)) {
        return FIM_ERR_CHANGED;
    }

    fim_status status;
    wchar_t *wide = final_path(handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, &status);
    if (wide == NULL && status == FIM_OK) {
        /* Normalizing short names needs access to every parent directory. */
        wide = final_path(handle, FILE_NAME_OPENED | VOLUME_NAME_DOS, &status);
    }
    if (wide == NULL) {
        return status;
    }

    wchar_t *shown = wide;
    if (wcsncmp(shown, L"\\\\?\\UNC\\", 8) == 0) {
        shown += 6;
        shown[0] = L'\\'; /* "\\?\UNC\server" is shown as "\\server" */
    } else if (wcsncmp(shown, L"\\\\?\\", 4) == 0) {
        shown += 4;
    }
    status = from_wide(shown, wcslen(shown), path);
    free(wide);
    return status;
}

fim_status fim_fs_close(fim_node *node) {
    free(node->link_target);
    node->link_target = NULL;
    if (!node->is_open) {
        return FIM_OK;
    }
    BOOL closed = CloseHandle((HANDLE)node->handle);
    node->handle = (intptr_t)INVALID_HANDLE_VALUE;
    node->is_open = false;
    return closed ? FIM_OK : status_from_win32(GetLastError());
}

static bool entry_is_directory(const fim_node *directory, const FILE_FULL_DIR_INFO *info,
                               const char *name, bool follow_symlinks) {
    fim_file_type type = FIM_TYPE_OTHER;
    if ((info->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        return (info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    /* For a reparse point, EaSize holds the tag. */
    if (classify_reparse_point(info->EaSize, info->FileAttributes, &type) != FIM_OK) {
        return false;
    }
    if (type != FIM_TYPE_SYMLINK || !follow_symlinks) {
        return type == FIM_TYPE_DIRECTORY;
    }

    lookup target;
    fim_metadata metadata;
    bool is_link;
    bool result = lookup_init(directory, name, &target) == FIM_OK &&
                  probe(&target, &(fim_open_options){.follow_symlinks = true}, &metadata, &is_link,
                        NULL) == FIM_OK &&
                  metadata.type == FIM_TYPE_DIRECTORY;
    free(target.text);
    return result;
}

static fim_status append_entry(const fim_node *directory, const FILE_FULL_DIR_INFO *info,
                               bool follow_symlinks, fim_dir_list *list, size_t *capacity) {
    size_t length = info->FileNameLength / sizeof(wchar_t);
    const wchar_t *wide = info->FileName;
    if ((length == 1 && wide[0] == L'.') || (length == 2 && wide[0] == L'.' && wide[1] == L'.')) {
        return FIM_OK;
    }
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
    char *name;
    fim_status status = from_wide(wide, length, &name);
    if (status != FIM_OK) {
        return status;
    }
    fim_dir_entry *entry = &list->entries[list->count++];
    *entry = (fim_dir_entry){
        .name = name,
        .is_directory = entry_is_directory(directory, info, name, follow_symlinks),
        .is_offline = is_offline_file(info->FileAttributes, info->EaSize),
    };
    if (entry->is_offline) {
        entry->size = (uint64_t)info->EndOfFile.QuadPart;
        entry->modified = time_from_ticks(info->LastWriteTime.QuadPart);
    }
    return FIM_OK;
}

fim_status fim_fs_list(const fim_node *directory, bool follow_symlinks, fim_dir_list *list) {
    enum { BUFFER_SIZE = 65536 };
    *list = (fim_dir_list){0};
    unsigned char *buffer = malloc(BUFFER_SIZE);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }

    size_t capacity = 0;
    fim_status status = FIM_OK;
    FILE_INFO_BY_HANDLE_CLASS request = FileFullDirectoryRestartInfo;
    while (status == FIM_OK) {
        if (!GetFileInformationByHandleEx((HANDLE)directory->handle, request, buffer,
                                          BUFFER_SIZE)) {
            DWORD error = GetLastError();
            if (error != ERROR_NO_MORE_FILES) {
                status = status_from_win32(error);
            }
            break;
        }
        request = FileFullDirectoryInfo;
        const unsigned char *position = buffer;
        for (;;) {
            const FILE_FULL_DIR_INFO *info = (const FILE_FULL_DIR_INFO *)position;
            status = append_entry(directory, info, follow_symlinks, list, &capacity);
            if (status != FIM_OK || info->NextEntryOffset == 0) {
                break;
            }
            position += info->NextEntryOffset;
        }
    }
    free(buffer);
    if (status != FIM_OK) {
        fim_fs_list_free(list);
    }
    return status;
}

void fim_fs_list_free(fim_dir_list *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->entries[i].name);
    }
    free(list->entries);
    *list = (fim_dir_list){0};
}

static const wchar_t stream_suffix[] = L":$DATA";
enum { STREAM_SUFFIX_LENGTH = sizeof stream_suffix / sizeof stream_suffix[0] - 1 };

static bool volume_has_streams(HANDLE handle) {
    DWORD flags = 0;
    return GetVolumeInformationByHandleW(handle, NULL, 0, NULL, NULL, &flags, NULL, 0) &&
           (flags & FILE_NAMED_STREAMS) != 0;
}

/* Asks for all streams at once, because there is no way to continue. The caller frees *data. If
 * there are no streams, *data is NULL. */
static fim_status query_streams(HANDLE handle, unsigned char **data, bool *supported) {
    enum { FIRST = 4096, MOST = 1 << 26 };
    *data = NULL;
    *supported = true;
    for (DWORD capacity = FIRST; capacity <= MOST; capacity *= 2) {
        unsigned char *buffer = malloc(capacity);
        if (buffer == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        if (GetFileInformationByHandleEx(handle, FileStreamInfo, buffer, capacity)) {
            *data = buffer;
            return FIM_OK;
        }
        DWORD error = GetLastError();
        free(buffer);
        switch (error) {
        case ERROR_HANDLE_EOF: /* a directory without any */
            return FIM_OK;
        case ERROR_MORE_DATA:
        case ERROR_INSUFFICIENT_BUFFER:
            break;
        case ERROR_INVALID_PARAMETER:
        case ERROR_INVALID_FUNCTION:
        case ERROR_NOT_SUPPORTED:
            *supported = volume_has_streams(handle);
            return *supported ? FIM_ERR_IO : FIM_OK;
        default:
            return status_from_win32(error);
        }
    }
    return FIM_ERR_IO;
}

/* Adds ":name:$DATA" to the list. The main content, "::$DATA", is left out. */
static fim_status append_stream(const FILE_STREAM_INFO *info, fim_stream_list *list,
                                size_t *capacity) {
    size_t length = info->StreamNameLength / sizeof(wchar_t);
    const wchar_t *wide = info->StreamName;
    if (length < 1 + STREAM_SUFFIX_LENGTH || wide[0] != L':' ||
        wmemcmp(wide + length - STREAM_SUFFIX_LENGTH, stream_suffix, STREAM_SUFFIX_LENGTH) != 0) {
        return FIM_ERR_IO; /* of a type that FIM does not know */
    }
    if (length == 1 + STREAM_SUFFIX_LENGTH) {
        return FIM_OK;
    }
    if (list->count == *capacity) {
        size_t grown = *capacity == 0 ? 4 : *capacity * 2;
        fim_stream_info *items = realloc(list->items, grown * sizeof *items);
        if (items == NULL) {
            return FIM_ERR_NO_MEMORY;
        }
        list->items = items;
        *capacity = grown;
    }
    char *name;
    fim_status status = from_wide(wide + 1, length - 1 - STREAM_SUFFIX_LENGTH, &name);
    if (status == FIM_OK) {
        list->items[list->count++] =
            (fim_stream_info){.name = name, .size = (uint64_t)info->StreamSize.QuadPart};
    }
    return status;
}

static int compare_streams(const void *left, const void *right) {
    return strcmp(((const fim_stream_info *)left)->name, ((const fim_stream_info *)right)->name);
}

fim_status fim_fs_list_streams(const fim_node *node, fim_stream_list *list) {
    *list = (fim_stream_list){0};
    unsigned char *data;
    fim_status status = query_streams((HANDLE)node->handle, &data, &list->supported);
    size_t capacity = 0;
    for (const unsigned char *position = data; status == FIM_OK && position != NULL;) {
        const FILE_STREAM_INFO *info = (const FILE_STREAM_INFO *)position;
        status = append_stream(info, list, &capacity);
        position = info->NextEntryOffset == 0 ? NULL : position + info->NextEntryOffset;
    }
    free(data);
    if (status != FIM_OK) {
        fim_fs_stream_list_free(list);
        return status;
    }
    if (list->count > 1) {
        qsort(list->items, list->count, sizeof *list->items, compare_streams);
    }
    return FIM_OK;
}

void fim_fs_stream_list_free(fim_stream_list *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].name);
    }
    free(list->items);
    *list = (fim_stream_list){0};
}

/* Opens a stream whose name is complete. */
static fim_status open_stream(const fim_node *node, const wchar_t *name, fim_node *stream) {
    HANDLE parent = (HANDLE)node->handle;
    size_t length = wcslen(name);
    /* As in open_content: only a cloud placeholder is a reparse point here. */
    bool follow = (node->metadata.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    HANDLE handle;
    fim_status status = open_child(parent, name, length, OPEN_FILE, follow, &handle);
    if (status == FIM_ERR_IN_USE) {
        stream->writers_allowed = true;
        status = open_child(parent, name, length, OPEN_FILE_SHARED, follow, &handle);
    }
    if (status != FIM_OK) {
        return status;
    }
    status = read_metadata(handle, &stream->metadata);
    if (status != FIM_OK) {
        (void)CloseHandle(handle); /* nothing was read; the first error is the useful one */
        return status;
    }
    stream->handle = (intptr_t)handle;
    stream->is_open = true;
    return FIM_OK;
}

fim_status fim_fs_open_stream(const fim_node *node, const char *name, fim_node *stream) {
    *stream =
        (fim_node){.handle = (intptr_t)INVALID_HANDLE_VALUE, .was_offline = node->was_offline};
    wchar_t *wide;
    size_t length;
    fim_status status = to_wide(name, &wide, &length);
    if (status != FIM_OK) {
        return status;
    }
    wchar_t *full = calloc(length + STREAM_SUFFIX_LENGTH + 2, sizeof *full);
    if (full == NULL) {
        status = FIM_ERR_NO_MEMORY;
    } else {
        full[0] = L':';
        memcpy(full + 1, wide, length * sizeof *full);
        memcpy(full + 1 + length, stream_suffix, sizeof stream_suffix);
        status = open_stream(node, full, stream);
    }
    free(full);
    free(wide);
    return status;
}

typedef struct {
    union { /* for the alignment */
        TOKEN_USER user;
        BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } info;
} current_user;

static fim_status get_current_user(current_user *user) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return status_from_win32(GetLastError());
    }
    DWORD size;
    fim_status status = GetTokenInformation(token, TokenUser, &user->info, sizeof user->info, &size)
                            ? FIM_OK
                            : status_from_win32(GetLastError());
    (void)CloseHandle(token);
    return status;
}

/* Everything that lets an account read the file, or give itself permission to do so. */
#define READ_RIGHTS                                                                                \
    (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED | WRITE_DAC | WRITE_OWNER)

/* The current user, the owner of the file, the system and its administrators. Administrators can
 * take any file anyway. */
static bool may_read_secrets(PSID sid, PSID user, PSID owner) {
    return EqualSid(sid, user) || (owner != NULL && EqualSid(sid, owner)) ||
           IsWellKnownSid(sid, WinCreatorOwnerRightsSid) ||
           IsWellKnownSid(sid, WinLocalSystemSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
}

static fim_status check_access_list(PACL list, PSID user, PSID owner) {
    if (list == NULL) { /* everyone can do everything */
        return FIM_ERR_KEY_EXPOSED;
    }
    for (DWORD i = 0; i < list->AceCount; i++) {
        void *entry;
        if (!GetAce(list, i, &entry)) {
            return status_from_win32(GetLastError());
        }
        const ACE_HEADER *header = entry;
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0 ||
            header->AceType == ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) { /* who it is for is not certain */
            return FIM_ERR_KEY_EXPOSED;
        }
        ACCESS_ALLOWED_ACE *allowed = entry;
        if ((allowed->Mask & READ_RIGHTS) != 0 &&
            !may_read_secrets((PSID)&allowed->SidStart, user, owner)) {
            return FIM_ERR_KEY_EXPOSED;
        }
    }
    return FIM_OK;
}

fim_status fim_fs_check_private(const fim_node *node) {
    current_user user;
    fim_status status = get_current_user(&user);
    if (status != FIM_OK) {
        return status;
    }
    /* The handle for the content does not give access to the list. An empty name opens the same
     * object again. */
    HANDLE handle;
    status = open_child((HANDLE)node->handle, L"", 0, OPEN_OWNER, false, &handle);
    if (status != FIM_OK) {
        return status;
    }
    PSID owner = NULL;
    PACL list = NULL;
    PSECURITY_DESCRIPTOR security = NULL;
    DWORD error = GetSecurityInfo(handle, SE_FILE_OBJECT,
                                  OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                                  NULL, &list, NULL, &security);
    (void)CloseHandle(handle); /* only looked at, so nothing can be lost */
    if (error != ERROR_SUCCESS) {
        return status_from_win32(error);
    }
    status = check_access_list(list, user.info.user.User.Sid, owner);
    (void)LocalFree(security);
    return status;
}

struct fim_output {
    fim_node directory;
    wchar_t *path;      /* of the file, with the long-path prefix */
    size_t name_offset; /* of the name in path */
    bool replace;
    PSECURITY_DESCRIPTOR security; /* NULL: inherited from the directory */
};

/*
 * Makes a descriptor that gives access only to the user that runs FIM, and inherits nothing. The
 * user is named, because the owner of new files can be the group of administrators.
 */
static fim_status make_owner_only(PSECURITY_DESCRIPTOR *security) {
    current_user user;
    fim_status status = get_current_user(&user);
    if (status != FIM_OK) {
        return status;
    }
    LPWSTR sid = NULL;
    if (!ConvertSidToStringSidW(user.info.user.User.Sid, &sid)) {
        return status_from_win32(GetLastError());
    }
    wchar_t text[FIM_SID_TEXT_SIZE + 32];
    (void)swprintf(text, sizeof text / sizeof text[0], L"D:P(A;;FA;;;%ls)", sid);
    (void)LocalFree(sid);
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1, security,
                                                                NULL)
               ? FIM_OK
               : status_from_win32(GetLastError());
}

static fim_status create_temporary(const fim_output *output, HANDLE *handle) {
    *handle = INVALID_HANDLE_VALUE;
    uint64_t number;
    fim_status status = fim_random_bytes(&number, sizeof number);
    if (status != FIM_OK) {
        return status;
    }
    enum { NAME_ROOM = 32 };
    wchar_t *path = calloc(output->name_offset + NAME_ROOM, sizeof *path);
    if (path == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    memcpy(path, output->path, output->name_offset * sizeof *path);
    (void)swprintf(path + output->name_offset, NAME_ROOM, L".fim-%016llx.tmp",
                   (unsigned long long)number);
    SECURITY_ATTRIBUTES attributes = {.nLength = sizeof attributes,
                                      .lpSecurityDescriptor = output->security};
    *handle =
        CreateFileW(path, GENERIC_WRITE | DELETE, 0, output->security != NULL ? &attributes : NULL,
                    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (*handle == INVALID_HANDLE_VALUE) {
        status = status_from_win32(GetLastError());
    }
    free(path);
    return status;
}

/* Deletes an open file when its handle is closed. */
static fim_status delete_on_close(HANDLE handle) {
    FILE_DISPOSITION_INFO info = {.DeleteFile = TRUE};
    return SetFileInformationByHandle(handle, FileDispositionInfo, &info, sizeof info)
               ? FIM_OK
               : status_from_win32(GetLastError());
}

/* Replaces the name in output->path, which exists, with the name as the directory stores it. */
static fim_status use_stored_name(fim_output *output) {
    WIN32_FIND_DATAW found;
    HANDLE search = FindFirstFileW(output->path, &found); /* the name contains no wildcards */
    if (search == INVALID_HANDLE_VALUE) {
        return status_from_win32(GetLastError());
    }
    (void)FindClose(search);
    size_t length = wcslen(found.cFileName);
    wchar_t *path = calloc(output->name_offset + length + 1, sizeof *path);
    if (path == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    memcpy(path, output->path, output->name_offset * sizeof *path);
    memcpy(path + output->name_offset, found.cFileName, length * sizeof *path);
    free(output->path);
    output->path = path;
    return FIM_OK;
}

static fim_status check_output(fim_output *output) {
    if (output->directory.metadata.type != FIM_TYPE_DIRECTORY) {
        return FIM_ERR_NOT_FOUND;
    }
    DWORD attributes = GetFileAttributesW(output->path);
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return FIM_ERR_IS_DIRECTORY;
        }
        if (!output->replace) {
            return FIM_ERR_EXISTS;
        }
        fim_status status = use_stored_name(output);
        if (status != FIM_OK) {
            return status;
        }
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
        return status_from_win32(GetLastError());
    }
    /* Better to find out now than after hashing for hours. */
    HANDLE handle;
    fim_status status = create_temporary(output, &handle);
    if (status == FIM_OK) {
        status = delete_on_close(handle);
        (void)CloseHandle(handle);
    }
    return status;
}

/* Fills in the path, and opens the directory that contains it. */
static fim_status open_output_directory(const char *path, fim_output *output) {
    fim_status status = to_long_path(path, &output->path);
    if (status != FIM_OK) {
        return status;
    }
    wchar_t *slash = wcsrchr(output->path, L'\\');
    /* A colon would name an alternate data stream. Devices such as NUL have no directory. */
    if (slash == NULL || slash[1] == L'\0' || wcspbrk(slash + 1, L":*?") != NULL ||
        wcsncmp(output->path, L"\\\\.\\", 4) == 0) {
        return FIM_ERR_NOT_FOUND;
    }
    output->name_offset = (size_t)(slash + 1 - output->path);
    char *directory;
    status = from_wide(output->path, output->name_offset, &directory);
    if (status == FIM_OK) {
        status = fim_fs_open_at(NULL, directory, &(fim_open_options){.follow_symlinks = true},
                                &output->directory);
        free(directory);
    }
    return status;
}

fim_status fim_output_open(const char *path, bool replace, fim_output_access access,
                           fim_output **output) {
    *output = NULL;
    fim_output *result = calloc(1, sizeof *result);
    if (result == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    result->replace = replace;
    fim_status status = access == FIM_OUTPUT_PRIVATE ? make_owner_only(&result->security) : FIM_OK;
    if (status == FIM_OK) {
        status = open_output_directory(path, result);
    }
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
    const wchar_t *start = output->path + output->name_offset;
    return from_wide(start, wcslen(start), name);
}

static fim_status write_all(HANDLE handle, const unsigned char *data, size_t size) {
    while (size > 0) {
        DWORD request = size < (size_t)1 << 30 ? (DWORD)size : (DWORD)1 << 30;
        DWORD written = 0;
        if (!WriteFile(handle, data, request, &written, NULL)) {
            return status_from_win32(GetLastError());
        }
        data += written;
        size -= written;
    }
    return FlushFileBuffers(handle) ? FIM_OK : status_from_win32(GetLastError());
}

/* Renames through the handle, so that it is certainly the file that was written. */
static fim_status rename_file(HANDLE handle, const wchar_t *path, bool replace) {
    size_t length = wcslen(path) * sizeof(wchar_t);
    size_t size = sizeof(FILE_RENAME_INFO) + length;
    if (size > MAXDWORD) {
        return FIM_ERR_NAME_TOO_LONG;
    }
    FILE_RENAME_INFO *info = calloc(1, size);
    if (info == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    info->ReplaceIfExists = replace;
    info->FileNameLength = (DWORD)length;
    memcpy(info->FileName, path, length);
    fim_status status = FIM_OK;
    if (!SetFileInformationByHandle(handle, FileRenameInfo, info, (DWORD)size)) {
        DWORD error = GetLastError();
        bool exists = error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS;
        status = exists ? FIM_ERR_EXISTS : status_from_win32(error);
    }
    free(info);
    return status;
}

fim_status fim_output_commit(fim_output *output, const void *data, size_t size) {
    HANDLE handle;
    fim_status status = create_temporary(output, &handle);
    if (status != FIM_OK) {
        return status;
    }
    status = write_all(handle, data, size);
    if (status == FIM_OK) {
        status = rename_file(handle, output->path, output->replace);
    }
    if (status != FIM_OK) {
        (void)delete_on_close(handle); /* the first error is the useful one */
    }
    if (!CloseHandle(handle) && status == FIM_OK) {
        status = status_from_win32(GetLastError());
    }
    return status;
}

void fim_output_close(fim_output *output) {
    if (output == NULL) {
        return;
    }
    (void)fim_fs_close(&output->directory); /* only a directory, so nothing can be lost */
    (void)LocalFree(output->security);
    free(output->path);
    free(output);
}

fim_platform fim_fs_platform(void) {
    return FIM_PLATFORM_WINDOWS;
}

const char *const *fim_fs_xattr_names(size_t *count) {
    *count = 0;
    return NULL;
}

fim_status fim_fs_host_name(char **name) {
    *name = NULL;
    wchar_t buffer[256];
    DWORD size = sizeof buffer / sizeof buffer[0];
    if (!GetComputerNameExW(ComputerNameDnsHostname, buffer, &size)) {
        return status_from_win32(GetLastError());
    }
    return from_wide(buffer, size, name);
}

/*
 * Opening a directory by path needs FILE_FLAG_BACKUP_SEMANTICS, which also bypasses permissions if
 * backup privilege is enabled, as some shells do for administrators. Disabling it in this process
 * makes every open respect permissions.
 */
static fim_status disable_backup_privilege(void) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) {
        return status_from_win32(GetLastError());
    }
    TOKEN_PRIVILEGES change = {.PrivilegeCount = 1}; /* no attributes: disabled */
    fim_status status = FIM_OK;
    /* Adjusting also succeeds if the account does not have the privilege. */
    if (!LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &change.Privileges[0].Luid) ||
        !AdjustTokenPrivileges(token, FALSE, &change, 0, NULL, NULL)) {
        status = status_from_win32(GetLastError());
    }
    (void)CloseHandle(token);
    return status;
}

/*
 * Windows can disguise cloud placeholders as ordinary files, depending on the program. FIM must see
 * them. The function has no header; it is missing before Windows 10 1803, where nothing is hidden.
 */
static void expose_placeholders(void) {
    typedef CHAR(NTAPI * set_mode_function)(CHAR mode);
    const CHAR expose = 2; /* PHCM_EXPOSE_PLACEHOLDERS */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) {
        return;
    }
    set_mode_function set_mode = (set_mode_function)(void *)GetProcAddress(
        ntdll, "RtlSetProcessPlaceholderCompatibilityMode");
    if (set_mode != NULL) {
        (void)set_mode(expose); /* fails only for an invalid mode */
    }
}

/* Debug builds report memory errors in a dialog, which blocks a program that nobody is watching. */
static void report_errors_as_text(void) {
#ifdef _DEBUG
    static const int types[] = {_CRT_WARN, _CRT_ERROR, _CRT_ASSERT};
    for (size_t i = 0; i < sizeof types / sizeof types[0]; i++) {
        (void)_CrtSetReportMode(types[i], _CRTDBG_MODE_FILE);
        (void)_CrtSetReportFile(types[i], _CRTDBG_FILE_STDERR);
    }
    (void)_set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
}

fim_status fim_fs_init(int *argc, char ***argv) {
    report_errors_as_text();
    expose_placeholders();
    fim_status status = disable_backup_privilege();
    if (status != FIM_OK) {
        return status;
    }
    int count = 0;
    wchar_t **wide = CommandLineToArgvW(GetCommandLineW(), &count);
    if (wide == NULL) {
        return status_from_win32(GetLastError());
    }

    char **args = calloc((size_t)count + 1, sizeof *args);
    if (args == NULL) {
        status = FIM_ERR_NO_MEMORY;
    }
    for (int i = 0; status == FIM_OK && i < count; i++) {
        status = from_wide(wide[i], wcslen(wide[i]), &args[i]);
    }
    (void)LocalFree(wide);

    if (status != FIM_OK) {
        fim_fs_args_free(count, args);
        return status;
    }
    *argc = count;
    *argv = args;
    return FIM_OK;
}

bool fim_fs_is_terminal(FILE *stream) {
    HANDLE handle = GetStdHandle(stream == stdout ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
    DWORD mode;
    return handle != NULL && handle != INVALID_HANDLE_VALUE && GetConsoleMode(handle, &mode) &&
           ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 ||
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING));
}

bool fim_fs_has_environment(const char *name) {
    return GetEnvironmentVariableA(name, NULL, 0) > 1; /* with the terminator */
}

fim_status fim_fs_environment(const char *name, char **value) {
    *value = NULL;
    wchar_t *wide_name;
    size_t length;
    fim_status status = to_wide(name, &wide_name, &length);
    if (status != FIM_OK) {
        return status;
    }
    DWORD capacity = GetEnvironmentVariableW(wide_name, NULL, 0);
    wchar_t *wide = NULL;
    if (capacity == 0) {
        status = FIM_ERR_NOT_FOUND;
    } else {
        wide = calloc(capacity, sizeof *wide);
        status = wide == NULL ? FIM_ERR_NO_MEMORY : FIM_OK;
    }
    if (status == FIM_OK) {
        DWORD count = GetEnvironmentVariableW(wide_name, wide, capacity);
        /* An empty value also gives 0. It cannot grow, because FIM never changes it. */
        status = count < capacity ? from_wide(wide, count, value) : FIM_ERR_IO;
        fim_secret_clear(wide, capacity * sizeof *wide);
    }
    free(wide);
    free(wide_name);
    return status;
}

static bool print_console(HANDLE console, const wchar_t *text) {
    DWORD written;
    return WriteConsoleW(console, text, (DWORD)wcslen(text), &written, NULL);
}

/* Reads a line of at most capacity bytes of UTF-8, including its terminator. */
static fim_status read_console_line(HANDLE input, char *buffer, size_t capacity, size_t *size) {
    wchar_t line[2048];
    DWORD count = 0;
    fim_status status = FIM_OK;
    if (!ReadConsoleW(input, line, sizeof line / sizeof line[0], &count, NULL)) {
        status = GetLastError() == ERROR_OPERATION_ABORTED ? FIM_ERR_INTERRUPTED : FIM_ERR_IO;
    } else if (count == 0) { /* Ctrl-C; its handler runs in another thread */
        status = FIM_ERR_INTERRUPTED;
    } else if (line[count - 1] != L'\n') {
        (void)FlushConsoleInputBuffer(input);
        status = FIM_ERR_TOO_LARGE;
    }
    if (status == FIM_OK) {
        count--;
        count -= count > 0 && line[count - 1] == L'\r' ? 1 : 0;
    }
    if (status == FIM_OK && count > 0) {
        int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, line, (int)count, buffer,
                                        (int)capacity - 1, NULL, NULL);
        if (bytes > 0) {
            *size = (size_t)bytes;
        } else {
            status = GetLastError() == ERROR_INSUFFICIENT_BUFFER ? FIM_ERR_TOO_LARGE
                                                                 : FIM_ERR_NAME_ENCODING;
        }
    }
    buffer[*size] = '\0';
    fim_secret_clear(line, sizeof line);
    return status;
}

static fim_status ask_console(HANDLE input, HANDLE output, const wchar_t *prompt, char *buffer,
                              size_t capacity, size_t *size) {
    DWORD before;
    if (!GetConsoleMode(input, &before)) {
        return FIM_ERR_IO;
    }
    DWORD silent =
        (before & ~(DWORD)ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
    if (!SetConsoleMode(input, silent)) {
        return FIM_ERR_IO;
    }
    fim_status status = print_console(output, prompt)
                            ? read_console_line(input, buffer, capacity, size)
                            : FIM_ERR_IO;
    if (!SetConsoleMode(input, before) && status == FIM_OK) {
        status = FIM_ERR_IO;
    }
    (void)print_console(output, L"\r\n"); /* only for looks, like the line end not shown */
    return status;
}

fim_status fim_fs_read_secret(const char *prompt, char *buffer, size_t capacity, size_t *size) {
    *size = 0;
    wchar_t *wide;
    size_t length;
    fim_status status = to_wide(prompt, &wide, &length);
    if (status != FIM_OK) {
        return status;
    }
    /* Named like this, they are the console even if the standard streams are not. */
    HANDLE input = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE output = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (input == INVALID_HANDLE_VALUE || output == INVALID_HANDLE_VALUE) {
        status = FIM_ERR_NOT_FOUND;
    } else {
        status = ask_console(input, output, wide, buffer, capacity, size);
    }
    if (input != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(input);
    }
    if (output != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(output);
    }
    free(wide);
    if (status != FIM_OK) {
        fim_secret_clear(buffer, capacity);
        *size = 0;
    }
    return status;
}

fim_status fim_fs_set_binary_stdout(void) {
    return _setmode(_fileno(stdout), _O_BINARY) == -1 ? FIM_ERR_IO : FIM_OK;
}

void fim_fs_args_free(int argc, char **argv) {
    if (argv == NULL) {
        return;
    }
    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);
}
