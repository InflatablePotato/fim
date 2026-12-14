#include "cli/baseline_file.h"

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

fim_status fim_read_file(const char *path, char **data, size_t *size) {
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

void fim_print_parse_error(const char *path, const char *kind, fim_status status,
                           const fim_baseline_error *error) {
    if (status != FIM_ERR_BASELINE) {
        fim_print_message(path, fim_status_message(status));
        return;
    }
    char message[256];
    if (error->entry > 0) {
        (void)snprintf(message, sizeof message, "invalid %s: entry %zu: %s", kind, error->entry,
                       error->message);
    } else {
        (void)snprintf(message, sizeof message, "invalid %s: %s", kind, error->message);
    }
    fim_print_message(path, message);
}

int fim_load_baseline(const char *path, fim_baseline *baseline) {
    char *data;
    size_t size;
    fim_status status = fim_read_file(path, &data, &size);
    if (status != FIM_OK) {
        fim_print_message(path, fim_status_message(status));
        return status == FIM_ERR_NO_MEMORY ? FIM_EXIT_IO : FIM_EXIT_BASELINE;
    }
    fim_baseline_error error;
    status = fim_baseline_parse(data, size, baseline, &error);
    free(data);
    if (status != FIM_OK) {
        fim_print_parse_error(path, "baseline", status, &error);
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
