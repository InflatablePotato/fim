#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "fs/fs.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <windows.h>

#include <shellapi.h>
#include <winioctl.h>

static fim_status status_from_win32(DWORD error) {
    switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
    case ERROR_INVALID_DRIVE:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:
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
    case ERROR_NO_UNICODE_TRANSLATION:
        return FIM_ERR_NAME_ENCODING;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return FIM_ERR_NO_MEMORY;
    default:
        return FIM_ERR_IO;
    }
}

static fim_status utf8_to_wide(const char *text, wchar_t **wide) {
    *wide = NULL;
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0);
    if (length <= 0) {
        return status_from_win32(GetLastError());
    }
    wchar_t *buffer = calloc((size_t)length, sizeof *buffer);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, buffer, length) != length) {
        free(buffer);
        return FIM_ERR_NAME_ENCODING;
    }
    *wide = buffer;
    return FIM_OK;
}

/* Converts exactly length UTF-16 units; the result is NUL-terminated. */
static fim_status wide_to_utf8(const wchar_t *wide, size_t length, char **text) {
    *text = NULL;
    if (length > INT_MAX) {
        return FIM_ERR_NAME_TOO_LONG;
    }
    int size = 0;
    if (length > 0) {
        size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, (int)length, NULL, 0, NULL,
                                   NULL);
        if (size <= 0) {
            return status_from_win32(GetLastError());
        }
    }
    char *buffer = calloc((size_t)size + 1, 1);
    if (buffer == NULL) {
        return FIM_ERR_NO_MEMORY;
    }
    if (length > 0 && WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, (int)length, buffer,
                                          size, NULL, NULL) != size) {
        free(buffer);
        return FIM_ERR_NAME_ENCODING;
    }
    *text = buffer;
    return FIM_OK;
}

static fim_status open_path(const char *path, DWORD access, DWORD flags, HANDLE *handle) {
    wchar_t *wide;
    fim_status status = utf8_to_wide(path, &wide);
    if (status != FIM_OK) {
        return status;
    }
    *handle = CreateFileW(wide, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          NULL, OPEN_EXISTING, flags, NULL);
    if (*handle == INVALID_HANDLE_VALUE) {
        status = status_from_win32(GetLastError());
    }
    free(wide);
    return status;
}

static fim_status check_regular_file(HANDLE handle, bool follow_symlinks) {
    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileType(handle) != FILE_TYPE_DISK) {
        return FIM_ERR_SPECIAL_FILE;
    }
    if (!GetFileInformationByHandle(handle, &info)) {
        return status_from_win32(GetLastError());
    }
    if (!follow_symlinks && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return FIM_ERR_IS_SYMLINK;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return FIM_ERR_IS_DIRECTORY;
    }
    return FIM_OK;
}

/*
 * Without FILE_FLAG_BACKUP_SEMANTICS, opening a directory fails with "access denied". This finds
 * the real reason. It only chooses the message: the open has already failed, and this handle
 * cannot read file contents.
 */
static fim_status explain_denied(const char *path, bool follow_symlinks) {
    HANDLE handle;
    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (!follow_symlinks) {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    if (open_path(path, FILE_READ_ATTRIBUTES, flags, &handle) != FIM_OK) {
        return FIM_ERR_PERMISSION;
    }
    fim_status status = check_regular_file(handle, follow_symlinks);
    (void)CloseHandle(handle);
    return status == FIM_ERR_IS_DIRECTORY || status == FIM_ERR_IS_SYMLINK ? status
                                                                          : FIM_ERR_PERMISSION;
}

fim_status fim_fs_open(const char *path, bool follow_symlinks, fim_file *file) {
    HANDLE handle;
    /* Never FILE_FLAG_BACKUP_SEMANTICS here: with backup privilege enabled, which some shells do
     * for administrators, it would bypass the file's read permissions. */
    DWORD flags = FILE_FLAG_SEQUENTIAL_SCAN;
    if (!follow_symlinks) {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    fim_status status = open_path(path, GENERIC_READ, flags, &handle);
    if (status == FIM_ERR_PERMISSION) {
        return explain_denied(path, follow_symlinks);
    }
    if (status != FIM_OK) {
        return status;
    }

    status = check_regular_file(handle, follow_symlinks);
    if (status != FIM_OK) {
        (void)CloseHandle(handle); /* nothing was read; the first error is the useful one */
        return status;
    }

    file->handle = (intptr_t)handle;
    return FIM_OK;
}

fim_status fim_fs_read(fim_file *file, void *buffer, size_t size, size_t *bytes_read) {
    DWORD request = size > MAXDWORD ? MAXDWORD : (DWORD)size;
    DWORD count = 0;
    *bytes_read = 0;
    if (!ReadFile((HANDLE)file->handle, buffer, request, &count, NULL)) {
        DWORD error = GetLastError();
        return error == ERROR_HANDLE_EOF ? FIM_OK : status_from_win32(error);
    }
    *bytes_read = count;
    return FIM_OK;
}

fim_status fim_fs_close(fim_file *file) {
    BOOL closed = CloseHandle((HANDLE)file->handle);
    file->handle = (intptr_t)INVALID_HANDLE_VALUE;
    return closed ? FIM_OK : status_from_win32(GetLastError());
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
        return FIM_OK; /* a reparse point, but not a link */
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
    fim_status status = wide_to_utf8(wide, length / sizeof(wchar_t), target);
    free(wide);
    return status;
}

fim_status fim_fs_read_link(const char *path, char **target) {
    *target = NULL;

    HANDLE handle;
    fim_status status =
        open_path(path, FILE_READ_ATTRIBUTES,
                  FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, &handle);
    if (status != FIM_OK) {
        return status;
    }

    unsigned char *data = malloc(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
    if (data == NULL) {
        status = FIM_ERR_NO_MEMORY;
    } else {
        DWORD size = 0;
        if (DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, NULL, 0, data,
                            MAXIMUM_REPARSE_DATA_BUFFER_SIZE, &size, NULL)) {
            status = parse_reparse_target(data, size, target);
        } else {
            DWORD error = GetLastError();
            /* The last three come from devices and filesystems without reparse points. */
            if (error != ERROR_NOT_A_REPARSE_POINT && error != ERROR_INVALID_FUNCTION &&
                error != ERROR_INVALID_PARAMETER && error != ERROR_NOT_SUPPORTED) {
                status = status_from_win32(error);
            }
        }
        free(data);
    }
    (void)CloseHandle(handle);
    return status;
}

fim_status fim_fs_args_init(int *argc, char ***argv) {
    int count = 0;
    wchar_t **wide = CommandLineToArgvW(GetCommandLineW(), &count);
    if (wide == NULL) {
        return status_from_win32(GetLastError());
    }

    fim_status status = FIM_OK;
    char **args = calloc((size_t)count + 1, sizeof *args);
    if (args == NULL) {
        status = FIM_ERR_NO_MEMORY;
    }
    for (int i = 0; status == FIM_OK && i < count; i++) {
        status = wide_to_utf8(wide[i], wcslen(wide[i]), &args[i]);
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

void fim_fs_args_free(int argc, char **argv) {
    if (argv == NULL) {
        return;
    }
    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);
}
