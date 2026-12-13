#include "cli/baseline_file.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include "cli/output.h"

/* Reads a whole open file. The caller frees *data. */
static fim_status read_all(fim_node *node, char **data, size_t *size) {
    *data = NULL;
    *size = 0;
    if (node->metadata.size > SIZE_MAX - 65536) {
        return FIM_ERR_NO_MEMORY;
    }
    size_t capacity = (size_t)node->metadata.size + 1; /* one more byte, to see the end */
    char *buffer = malloc(capacity);
    size_t used = 0;
    while (buffer != NULL) {
        size_t count;
        fim_status status = fim_fs_read(node, buffer + used, capacity - used, &count);
        if (status != FIM_OK) {
            free(buffer);
            return status;
        }
        if (count == 0) {
            *data = buffer;
            *size = used;
            return FIM_OK;
        }
        used += count;
        if (used == capacity) { /* it has grown */
            free(buffer);
            return FIM_ERR_CHANGED;
        }
    }
    return FIM_ERR_NO_MEMORY;
}

static fim_status read_file(const char *path, char **data, size_t *size) {
    fim_node node;
    fim_status status =
        fim_fs_open_at(NULL, path, &(fim_open_options){.include_offline = true}, &node);
    if (status != FIM_OK) {
        return status;
    }
    switch (node.metadata.type) {
    case FIM_TYPE_REGULAR:
        status = read_all(&node, data, size);
        break;
    case FIM_TYPE_DIRECTORY:
        status = FIM_ERR_IS_DIRECTORY;
        break;
    default:
        status = FIM_ERR_SPECIAL_FILE; /* also a link: what it leads to can be changed unseen */
        break;
    }
    (void)fim_fs_close(&node); /* only read from, so nothing can be lost */
    return status;
}

int fim_load_baseline(const char *path, fim_baseline *baseline) {
    char *data;
    size_t size;
    fim_status status = read_file(path, &data, &size);
    if (status != FIM_OK) {
        fim_print_message(path, fim_status_message(status));
        return status == FIM_ERR_NO_MEMORY ? FIM_EXIT_IO : FIM_EXIT_BASELINE;
    }
    fim_baseline_error error;
    status = fim_baseline_parse(data, size, baseline, &error);
    free(data);
    if (status == FIM_ERR_BASELINE) {
        char message[256];
        if (error.entry > 0) {
            (void)snprintf(message, sizeof message, "invalid baseline: entry %zu: %s", error.entry,
                           error.message);
        } else {
            (void)snprintf(message, sizeof message, "invalid baseline: %s", error.message);
        }
        fim_print_message(path, message);
    } else if (status != FIM_OK) {
        fim_print_message(path, fim_status_message(status));
    }
    return fim_status_exit_code(status);
}

fim_status fim_open_root(const char *path, const fim_open_options *options, fim_node *root,
                         char **absolute) {
    *absolute = NULL;
    fim_status status = fim_fs_open_at(NULL, path, options, root);
    if (status != FIM_OK) {
        return status;
    }
    if (root->metadata.type != FIM_TYPE_DIRECTORY) {
        status =
            root->metadata.type == FIM_TYPE_SYMLINK ? FIM_ERR_IS_SYMLINK : FIM_ERR_NOT_DIRECTORY;
    } else {
        status = fim_fs_handle_path(root, absolute);
    }
    if (status != FIM_OK) {
        (void)fim_fs_close(root); /* only read from, so nothing can be lost */
    }
    return status;
}

fim_status fim_print_field(const char *label, const char *text) {
    (void)printf("%-13s", label);
    fim_status status = fim_print_text(text);
    (void)putchar('\n');
    return status;
}

fim_status fim_print_options(const fim_baseline_options *options) {
    (void)printf("%-13s", "Exclusions:");
    fim_status status = FIM_OK;
    for (size_t i = 0; status == FIM_OK && i < options->exclude_count; i++) {
        (void)fputs(i == 0 ? "" : ", ", stdout);
        status = fim_print_text(options->exclude[i]);
    }
    if (options->exclude_count > 0 && options->exclude_icase) {
        (void)fputs(" (ignoring case)", stdout);
    }
    for (size_t i = 0; status == FIM_OK && i < options->exclude_file_count; i++) {
        (void)fputs(i == 0 && options->exclude_count == 0 ? "" : ", ", stdout);
        status = fim_print_text(options->exclude_files[i]);
        (void)fputs(" (only as a regular file)", stdout);
    }
    (void)puts(options->exclude_count + options->exclude_file_count == 0 ? "none" : "");

    const struct {
        bool set;
        const char *name;
    } flags[] = {{options->follow_symlinks, "follow-symlinks"},
                 {options->cross_mounts, "cross-mounts"},
                 {options->include_offline, "include-offline"}};
    bool any = false;
    (void)printf("%-13s", "Options:");
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        if (flags[i].set) {
            (void)printf("%s%s", any ? ", " : "", flags[i].name);
            any = true;
        }
    }
    if (options->max_depth != 0) {
        (void)printf("%smax-depth %" PRIu32, any ? ", " : "", options->max_depth);
        any = true;
    }
    (void)puts(any ? "" : "none");
    return status;
}

void fim_print_no_digest(const fim_baseline_counts *counts) {
    uint64_t placeholder = counts->skipped[FIM_SKIP_PLACEHOLDER];
    uint64_t pseudo = counts->skipped[FIM_SKIP_PSEUDO_FS];
    (void)printf("No baseline digest: %" PRIu64 " (error %" PRIu64 ", placeholder %" PRIu64
                 ", pseudo-filesystem %" PRIu64 ")\n",
                 counts->errors + placeholder + pseudo, counts->errors, placeholder, pseudo);
}
