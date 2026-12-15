/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Walks a directory like "fim hash", but pauses at each object so that the integration tests can
 * change the tree at an exact point. The object has then been opened (and a directory listed), but
 * no content has been read.
 *
 *     walk_probe follow|nofollow|retry <directory>
 *
 * "retry" is "nofollow", but hashes a file that changed once more, as the commands do.
 *
 * For each object it prints "<path>", waits for a line on standard input, and then prints
 * "<result>\t<target>". The result is a digest for a file, "-" for anything else, or an error
 * message. The target is that of a link, followed or not, or "-".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/output.h"
#include "core/hash_file.h"
#include "core/walk.h"

static fim_status print_name(const char *name, char end) {
    char *escaped;
    fim_status status = fim_escape_name(name, &escaped);
    if (status == FIM_OK) {
        (void)printf("%s%c", escaped, end);
        free(escaped);
    }
    return status;
}

static fim_status wait_for_line(void) {
    int c;
    do {
        c = getchar();
    } while (c != '\n' && c != EOF);
    return c == '\n' ? FIM_OK : FIM_ERR_IO;
}

typedef struct {
    const fim_walk_options *options;
    fim_hasher *hasher;
    bool retry;
} probe_run;

static fim_status visit(void *context, const fim_walk_entry *entry) {
    const probe_run *run = context;
    fim_status status = print_name(entry->path, '\n');
    if (status != FIM_OK || fflush(stdout) != 0) {
        return FIM_ERR_IO;
    }
    status = wait_for_line();
    if (status != FIM_OK) {
        return status;
    }

    char digest[FIM_DIGEST_TEXT_SIZE] = "-";
    char *path = NULL;
    fim_status result = entry->status;
    if (result == FIM_OK && entry->node->metadata.type == FIM_TYPE_REGULAR) {
        result = run->retry ? fim_hash_with_retry(run->hasher, entry->parent, entry->name,
                                                  &run->options->open, entry->retried, entry->node,
                                                  FIM_ALG_SHA256, digest)
                            : fim_hash_node(run->hasher, entry->node, FIM_ALG_SHA256, digest);
    }
    if (result == FIM_OK && entry->node->followed_link && entry->node->is_open) {
        result = fim_fs_handle_path(entry->node, &path);
    }
    (void)printf("%s\t", result == FIM_OK ? digest : fim_status_message(result));
    const char *target = path;
    if (target == NULL && entry->node != NULL) {
        target = entry->node->link_target;
    }
    status = print_name(target == NULL ? "-" : target, '\n');
    free(path);
    return status == FIM_OK && fflush(stdout) == 0 ? FIM_OK : FIM_ERR_IO;
}

int main(int argc, char **argv) {
    if (fim_fs_init(&argc, &argv) != FIM_OK) {
        return 2;
    }
    fim_status status = FIM_ERR_USAGE;
    if (argc == 3) {
        fim_walk_options options = {.open.follow_symlinks = strcmp(argv[1], "follow") == 0};
        probe_run run = {.options = &options, .retry = strcmp(argv[1], "retry") == 0};
        fim_node root;
        status = fim_hasher_new(&run.hasher);
        if (status == FIM_OK) {
            status = fim_fs_open_at(NULL, argv[2], &(fim_open_options){0}, &root);
        }
        if (status == FIM_OK) {
            status = fim_walk(&root, &options, visit, &run);
            if (fim_fs_close(&root) != FIM_OK) {
                status = FIM_ERR_IO;
            }
        }
        fim_hasher_free(run.hasher);
    }
    if (status != FIM_OK) {
        (void)fprintf(stderr, "walk_probe: %s\n", fim_status_message(status));
    }
    fim_fs_args_free(argc, argv);
    return status == FIM_OK ? 0 : 1;
}
