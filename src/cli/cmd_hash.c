/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>

#include "baseline/json.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "core/exclude.h"
#include "core/hash_file.h"
#include "core/path.h"
#include "core/walk.h"

typedef struct {
    const fim_args *args;
    const fim_walk_options *options;
    fim_hasher *hasher;
    const char *operand; /* the path on the command line that is being hashed */
    bool printed;        /* a block has been printed, so the next needs a blank line */
    int exit_code;
    fim_json_writer json; /* used only for FIM_FORMAT_JSON */
    yyjson_mut_val *entries;
} hash_run;

/*
 * Prints the first line of a block. target is NULL if the object is not a link. Errors go to the
 * stream's error flag, which fim_flush_stdout checks.
 */
static fim_status print_name(hash_run *run, const char *name, const char *target) {
    char *shown_name = NULL;
    char *shown_target = NULL;
    fim_status status = fim_escape_name(name, &shown_name);
    if (status == FIM_OK && target != NULL) {
        status = fim_escape_name(target, &shown_target);
    }
    if (status == FIM_OK) {
        (void)printf("%sFile:      %s%s%s\n", run->printed ? "\n" : "", shown_name,
                     shown_target != NULL ? " -> " : "", shown_target != NULL ? shown_target : "");
        run->printed = true;
    }
    free(shown_target);
    free(shown_name);
    return status;
}

/*
 * Finds what to show after "->". For a followed link this is the path of the open object, never
 * the text of the link, so that it always names what was hashed. *target may become NULL.
 */
static fim_status get_target(const fim_node *node, const char **target, char **allocated) {
    *allocated = NULL;
    *target = node->link_target;
    if (!node->followed_link) {
        return FIM_OK;
    }
    fim_status status = node->is_open ? fim_fs_handle_path(node, allocated) : FIM_OK;
    *target = *allocated != NULL ? *allocated : "(path unavailable)";
    return status;
}

static fim_status print_file(hash_run *run, const char *name, const fim_walk_entry *entry) {
    fim_node *node = entry->node;
    fim_algorithm algorithm = run->args->algorithm;
    char digest[FIM_DIGEST_TEXT_SIZE];
    fim_status status =
        fim_hash_with_retry(run->hasher, entry->parent, entry->name, &run->options->open,
                            entry->retried, node, algorithm, digest);
    if (status != FIM_OK) {
        return status;
    }
    const char *target;
    char *allocated;
    status = get_target(node, &target, &allocated);
    if (status == FIM_OK) {
        status = print_name(run, name, target);
    }
    if (status == FIM_OK) {
        (void)printf("Algorithm: %s\nDigest:    %s\n", fim_algorithm_label(algorithm), digest);
    }
    free(allocated);
    return status;
}

/* Prints an object that has no digest, so that nothing in a directory is left out silently. */
static fim_status print_type(hash_run *run, const char *name, const fim_node *node,
                             const char *type) {
    const char *target;
    char *allocated;
    fim_status status = get_target(node, &target, &allocated);
    if (status == FIM_OK) {
        status = print_name(run, name, target);
    }
    if (status == FIM_OK) {
        (void)printf("Type:      %s\n", type);
    }
    free(allocated);
    return status;
}

static fim_status print_object(hash_run *run, const char *name, const fim_walk_entry *entry) {
    if (entry->status != FIM_OK) {
        return entry->status;
    }
    fim_node *node = entry->node;
    switch (node->metadata.type) {
    case FIM_TYPE_REGULAR:
        return print_file(run, name, entry);
    case FIM_TYPE_DIRECTORY:
        if (entry->limit == FIM_NOT_ENTERED_MOUNT) {
            return print_type(run, name, node, "directory on another filesystem (not entered)");
        }
        if (entry->limit == FIM_NOT_ENTERED_DEPTH) {
            return print_type(run, name, node, "directory at the maximum depth (not entered)");
        }
        return node->followed_link
                   ? print_type(run, name, node, "symbolic link to a directory (followed)")
                   : FIM_OK;
    case FIM_TYPE_SYMLINK:
        return print_type(run, name, node, "symbolic link (not followed)");
    case FIM_TYPE_FIFO:
        return print_type(run, name, node, "FIFO (not read)");
    case FIM_TYPE_SOCKET:
        return print_type(run, name, node, "socket (not read)");
    case FIM_TYPE_CHAR_DEVICE:
        return print_type(run, name, node, "character device (not read)");
    case FIM_TYPE_BLOCK_DEVICE:
        return print_type(run, name, node, "block device (not read)");
    case FIM_TYPE_OTHER:
    case FIM_TYPE_UNKNOWN:
    case FIM_TYPE_COUNT:
        break;
    }
    return print_type(run, name, node, "special file (not read)");
}

static void report_error(hash_run *run, const char *name, fim_status status) {
    fim_print_error(name, status);
    run->exit_code = fim_status_exit_code(status);
}

/* Adds an object to the JSON output. path is empty if the user named it. */
static fim_status add_object(hash_run *run, const char *name, const fim_walk_entry *entry) {
    fim_json_writer *w = &run->json;
    fim_node *node = entry->node;
    fim_file_type type = node != NULL ? node->metadata.type : entry->type;
    fim_status found = entry->status;
    if (found == FIM_OK && type == FIM_TYPE_DIRECTORY && entry->limit == FIM_ENTERED &&
        !node->followed_link) {
        return FIM_OK; /* what is in it says more */
    }
    char digest[FIM_DIGEST_TEXT_SIZE];
    if (found == FIM_OK && type == FIM_TYPE_REGULAR) {
        found = fim_hash_with_retry(run->hasher, entry->parent, entry->name, &run->options->open,
                                    entry->retried, node, run->args->algorithm, digest);
    }
    if (found == FIM_ERR_NO_MEMORY || found == FIM_ERR_CRYPTO || found == FIM_ERR_INTERRUPTED) {
        return found;
    }
    const char *target = NULL;
    char *allocated = NULL;
    fim_status status = found == FIM_OK ? get_target(node, &target, &allocated) : FIM_OK;

    yyjson_mut_val *object = yyjson_mut_arr_add_obj(w->doc, run->entries);
    if (status == FIM_OK) {
        status = fim_json_add_path(w, object, name, false, "path", "path_b64", "path_display");
    }
    fim_json_check(w, yyjson_mut_obj_add_str(w->doc, object, "type", fim_type_name(type)));
    const char *result = found == FIM_OK ? "ok" : fim_status_is_skip(found) ? "skipped" : "error";
    fim_json_check(w, yyjson_mut_obj_add_str(w->doc, object, "status", result));
    if (found == FIM_OK && type == FIM_TYPE_REGULAR) {
        fim_json_add_copy(w, object, "hash", digest);
    }
    if (status == FIM_OK && target != NULL) {
        status = fim_json_add_path(w, object, target, false, "link_target", "link_target_b64",
                                   "link_target_display");
    }
    free(allocated);
    if (found == FIM_OK) {
        return status;
    }
    if (fim_status_is_skip(found)) {
        fim_json_check(w, yyjson_mut_obj_add_str(w->doc, object, "reason",
                                                 fim_skip_reason_name(found == FIM_ERR_OFFLINE
                                                                          ? FIM_SKIP_PLACEHOLDER
                                                                          : FIM_SKIP_PSEUDO_FS)));
    } else {
        fim_json_check(
            w, yyjson_mut_obj_add_str(w->doc, object, "error", fim_operand_error_name(found)));
    }
    if (!fim_status_is_skip(found) || entry->path[0] == '\0') {
        run->exit_code = fim_status_exit_code(found);
    }
    return status;
}

/* Reports one object. Fails only if standard output does or on Ctrl-C, which end the command. */
static fim_status hash_entry(void *context, const fim_walk_entry *entry) {
    hash_run *run = context;
    char *joined = NULL;
    const char *name = run->operand;
    fim_status status = FIM_OK;
    if (entry->path[0] != '\0') {
        status = fim_path_join(run->operand, entry->path, &joined);
        name = status == FIM_OK ? joined : entry->path;
    }
    if (status == FIM_OK && run->args->format == FIM_FORMAT_JSON) {
        status = add_object(run, name, entry);
        free(joined);
        return status;
    }
    if (status == FIM_OK) {
        status = print_object(run, name, entry);
    }
    if (status == FIM_ERR_INTERRUPTED) {
        free(joined);
        return status;
    }
    if (fim_status_is_skip(status) && entry->path[0] != '\0') {
        fim_print_error(name, status); /* skipped by design, like a link; but see check_operand */
    } else if (status != FIM_OK) {
        report_error(run, name, status);
    }
    free(joined);
    return fim_flush_stdout();
}

/* Unlike inside a directory, anything named by the user that has no digest is an error. */
static fim_status check_operand(const fim_node *node) {
    switch (node->metadata.type) {
    case FIM_TYPE_REGULAR:
    case FIM_TYPE_DIRECTORY:
        return FIM_OK;
    case FIM_TYPE_SYMLINK:
        return FIM_ERR_IS_SYMLINK;
    default:
        return FIM_ERR_SPECIAL_FILE;
    }
}

static fim_status hash_operand(hash_run *run) {
    const fim_walk_options *options = run->options;
    fim_node node;
    fim_walk_entry entry = {.path = "", .name = run->operand};
    entry.status = fim_fs_open_at(NULL, run->operand, &options->open, &node);
    if (entry.status == FIM_ERR_CHANGED) {
        entry.retried = true;
        entry.status = fim_fs_open_at(NULL, run->operand, &options->open, &node);
    }
    bool opened = entry.status == FIM_OK;
    if (opened) {
        entry.status = check_operand(&node);
        entry.node = &node;
    }
    fim_status status = hash_entry(run, &entry);
    if (status == FIM_OK && entry.status == FIM_OK && node.metadata.type == FIM_TYPE_DIRECTORY) {
        status = fim_walk(&node, options, hash_entry, run);
    }
    if (opened) {
        (void)fim_fs_close(&node); /* only read from, so nothing can be lost */
    }
    return status;
}

static fim_status start_json(hash_run *run) {
    fim_json_writer *w = &run->json;
    yyjson_mut_val *root;
    fim_status status = fim_json_start(w, "fim-hash", &root);
    if (status == FIM_OK) {
        fim_json_check(w, yyjson_mut_obj_add_str(w->doc, root, "algorithm",
                                                 fim_algorithm_name(run->args->algorithm)));
        run->entries = yyjson_mut_arr(w->doc); /* added at the end */
    }
    return status;
}

/* status is the result of the command so far. */
static fim_status finish_json(hash_run *run, fim_status status) {
    fim_json_writer *w = &run->json;
    if (status == FIM_OK) {
        yyjson_mut_val *root = yyjson_mut_doc_get_root(w->doc);
        fim_json_check(w, yyjson_mut_obj_add_int(w->doc, root, "exit_code", run->exit_code));
        fim_json_check(w, yyjson_mut_obj_add_val(w->doc, root, "entries", run->entries));
    }
    char *text;
    size_t size;
    status = fim_json_finish(w, status, &text, &size);
    return fim_print_bytes(status, text, size);
}

int fim_run_hash(const fim_args *args) {
    fim_exclude *exclude;
    fim_status status =
        fim_exclude_new(args->excludes, args->exclude_count, args->exclude_ignore_case, &exclude);
    if (status != FIM_OK) {
        fim_print_error("exclusion patterns", status);
        return fim_status_exit_code(status);
    }
    fim_walk_options options = {.open = {.follow_symlinks = args->follow_symlinks,
                                         .include_offline = args->include_offline},
                                .cross_mounts = args->cross_mounts,
                                .max_depth = args->max_depth,
                                .exclude = exclude};
    hash_run run = {.args = args, .options = &options, .exit_code = FIM_EXIT_OK};

    bool json = args->format == FIM_FORMAT_JSON;
    run.operand = "standard output"; /* what an error is about if it has to do with no file */
    status = fim_hasher_new(&run.hasher);
    if (status == FIM_OK && json) {
        status = start_json(&run);
    }
    for (size_t i = 0; status == FIM_OK && i < args->file_count; i++) {
        run.operand = args->files[i];
        status = hash_operand(&run);
    }
    if (json) {
        bool done = status == FIM_OK;
        status = finish_json(&run, status);
        run.operand = done ? "standard output" : run.operand;
    }
    if (status == FIM_ERR_INTERRUPTED) {
        fim_print_message(NULL, fim_status_message(status));
        run.exit_code = fim_status_exit_code(status);
    } else if (status != FIM_OK) {
        report_error(&run, status == FIM_ERR_IO ? "standard output" : run.operand, status);
    }
    fim_hasher_free(run.hasher);
    fim_exclude_free(exclude);
    return run.exit_code;
}
