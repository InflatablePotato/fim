/* SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "baseline/json.h"
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "cli/terminal.h"
#include "core/hash_file.h"
#include "core/path.h"
#include "reporting/text.h"
#include "verification/checksum_file.h"

typedef enum { VERIFIED, MISMATCH, MISSING, INACCESSIBLE, INVALID, RESULT_COUNT } verify_result;

static const struct {
    const char *name; /* in JSON */
    const char *text;
    const char *column; /* in the summary */
    int exit_code;
    fim_result color; /* gets the colour of this result */
} results[RESULT_COUNT] = {
    [VERIFIED] = {"verified", "Verified", "Verified", FIM_EXIT_OK, FIM_RESULT_OK},
    [MISMATCH] = {"mismatch", "Hash mismatch", "Mismatch", FIM_EXIT_DIFFERENCES,
                  FIM_RESULT_MODIFIED},
    [MISSING] = {"missing", "File missing", "Missing", FIM_EXIT_IO, FIM_RESULT_ERROR},
    [INACCESSIBLE] = {"inaccessible", "File inaccessible", "Inaccessible", FIM_EXIT_IO,
                      FIM_RESULT_ERROR},
    [INVALID] = {"invalid", "Invalid expected checksum", "Invalid", FIM_EXIT_BASELINE,
                 FIM_RESULT_ERROR},
};

typedef struct {
    const fim_args *args;
    fim_open_options open;
    fim_hasher *hasher;
    uint64_t counts[RESULT_COUNT];
    uint64_t ignored;
    int exit_code;
    bool color;
    fim_json_writer json; /* used only for FIM_FORMAT_JSON */
    yyjson_mut_val *entries;
} verify_run;

/* What was found out about one file. */
typedef struct {
    const fim_checksum *expected;
    verify_result result;
    fim_status error; /* for MISSING and INACCESSIBLE */
    char actual[FIM_DIGEST_TEXT_SIZE];
} outcome;

static fim_status check_type(const fim_node *node) {
    switch (node->metadata.type) {
    case FIM_TYPE_REGULAR:
        return FIM_OK;
    case FIM_TYPE_DIRECTORY:
        return FIM_ERR_IS_DIRECTORY;
    case FIM_TYPE_SYMLINK:
        return FIM_ERR_IS_SYMLINK;
    default:
        return FIM_ERR_SPECIAL_FILE;
    }
}

static fim_status hash_path(fim_hasher *hasher, const char *path, const fim_open_options *options,
                            fim_algorithm algorithm, char digest[FIM_DIGEST_TEXT_SIZE]) {
    fim_node node;
    fim_status status = fim_fs_open_at(NULL, path, options, &node);
    bool retried = status == FIM_ERR_CHANGED;
    if (retried) {
        status = fim_fs_open_at(NULL, path, options, &node);
    }
    if (status != FIM_OK) {
        return status;
    }
    status = check_type(&node);
    if (status == FIM_OK) {
        status =
            fim_hash_with_retry(hasher, NULL, path, options, retried, &node, algorithm, digest);
    }
    (void)fim_fs_close(&node); /* only read from, so nothing can be lost */
    return status;
}

/*
 * A checksum file is untrusted. On Windows, opening a path on a server sends it the user's
 * credentials, and the same form of path names devices. So does a name such as "CON" or "nul.txt"
 * in any directory: reading the console would wait for input.
 */
static bool is_refused_path(const char *path) {
    if (fim_fs_platform() != FIM_PLATFORM_WINDOWS) {
        return false;
    }
    return ((path[0] == '\\' || path[0] == '/') && (path[1] == '\\' || path[1] == '/')) ||
           fim_path_has_device_name(path);
}

/* Fails only if the command cannot continue. */
static fim_status check_file(const verify_run *run, outcome *o) {
    const fim_checksum *expected = o->expected;
    bool from_file = run->args->checksum_file != NULL;
    if (!expected->is_valid || (from_file && is_refused_path(expected->name))) {
        o->result = INVALID;
        return FIM_OK;
    }
    fim_status status =
        hash_path(run->hasher, expected->name, &run->open, expected->algorithm, o->actual);
    switch (status) {
    case FIM_OK:
        o->result = strcmp(o->actual, expected->digest) == 0 ? VERIFIED : MISMATCH;
        return FIM_OK;
    case FIM_ERR_NO_MEMORY:
    case FIM_ERR_CRYPTO:
    case FIM_ERR_INTERRUPTED:
        return status;
    default:
        o->result = status == FIM_ERR_NOT_FOUND ? MISSING : INACCESSIBLE;
        o->error = status;
        return FIM_OK;
    }
}

static fim_status print_outcome(const verify_run *run, const outcome *o) {
    const fim_checksum *expected = o->expected;
    fim_buffer text = {0};
    if (expected->name != NULL) {
        fim_buffer_add_name(&text, expected->name);
    } else {
        fim_buffer_add_name(&text, run->args->checksum_file);
    }
    fim_buffer_add(&text, ": ");
    fim_text_color(&text, results[o->result].color, run->color);
    fim_buffer_add(&text, results[o->result].text);
    fim_text_color_end(&text, run->color);
    if (o->result == INVALID) {
        fim_buffer_format(&text, " (line %" PRIu64 "%s)", expected->line,
                          expected->name == NULL ? ", malformed"
                          : expected->is_valid   ? ", network or device path"
                                                 : "");
    } else if (o->result == INACCESSIBLE) {
        fim_buffer_format(&text, " (%s)", fim_status_message(o->error));
    } else if (o->result == MISMATCH) {
        fim_buffer_format(&text, "\n  Expected: %s\n  Actual:   %s", expected->digest, o->actual);
    }
    fim_buffer_add(&text, "\n");
    return fim_buffer_print(&text);
}

static fim_status add_outcome(verify_run *run, const outcome *o) {
    fim_json_writer *w = &run->json;
    const fim_checksum *expected = o->expected;
    yyjson_mut_val *object = yyjson_mut_arr_add_obj(w->doc, run->entries);
    fim_json_check(w, yyjson_mut_obj_add_str(w->doc, object, "result", results[o->result].name));
    fim_status status = FIM_OK;
    if (expected->name != NULL) {
        status =
            fim_json_add_path(w, object, expected->name, false, "path", "path_b64", "path_display");
    }
    if (run->args->checksum_file != NULL) {
        fim_json_check(w, yyjson_mut_obj_add_uint(w->doc, object, "line", expected->line));
    }
    if (expected->is_valid) {
        fim_json_add_copy(w, object, "expected", expected->digest);
    }
    if (o->result == VERIFIED || o->result == MISMATCH) {
        fim_json_add_copy(w, object, "actual", o->actual);
    }
    if (o->error != FIM_OK) {
        fim_json_check(
            w, yyjson_mut_obj_add_str(w->doc, object, "error", fim_operand_error_name(o->error)));
    }
    return status;
}

static fim_status verify_one(verify_run *run, const fim_checksum *expected) {
    outcome o = {.expected = expected, .result = INVALID};
    fim_status status = check_file(run, &o);
    if (status != FIM_OK) {
        return status;
    }
    if (o.result == MISSING && run->args->ignore_missing) {
        run->ignored++;
        return FIM_OK;
    }
    run->counts[o.result]++;
    run->exit_code = fim_exit_code_worst(run->exit_code, results[o.result].exit_code);
    if (run->args->format == FIM_FORMAT_JSON) {
        return add_outcome(run, &o);
    }
    return run->args->quiet && o.result == VERIFIED ? FIM_OK : print_outcome(run, &o);
}

static fim_status print_summary(const verify_run *run) {
    fim_buffer text = {0};
    if (run->args->checksum_file != NULL && !run->args->quiet) {
        fim_buffer_add(&text, "\n");
        for (int i = 0; i < RESULT_COUNT; i++) {
            fim_buffer_format(&text, "%s%s %" PRIu64, i == 0 ? "" : " \xC2\xB7 ", results[i].column,
                              run->counts[i]);
        }
        fim_buffer_add(&text, "\n");
    }
    if (run->args->ignore_missing) {
        fim_buffer_format(&text, "Ignored, because they are missing: %" PRIu64 "\n", run->ignored);
    }
    const char *found = run->counts[MISMATCH] > 0 ? "MISMATCH FOUND" : "NO MISMATCH";
    if (run->exit_code == FIM_EXIT_OK) {
        found = "ALL VERIFIED";
    }
    fim_buffer_format(&text, "Result: %s%s (exit %d)\n",
                      run->exit_code > FIM_EXIT_DIFFERENCES ? "INCOMPLETE, " : "", found,
                      run->exit_code);
    return fim_buffer_print(&text);
}

static fim_status start_json(verify_run *run) {
    fim_json_writer *w = &run->json;
    yyjson_mut_val *root;
    fim_status status = fim_json_start(w, "fim-verify", &root);
    if (status != FIM_OK) {
        return status;
    }
    run->entries = yyjson_mut_arr(w->doc); /* added at the end */
    fim_json_check(w, run->entries != NULL);
    if (run->args->checksum_file == NULL) {
        fim_json_check(w, yyjson_mut_obj_add_null(w->doc, root, "checksum_file"));
        return FIM_OK;
    }
    return fim_json_add_path(w, root, run->args->checksum_file, false, "checksum_file",
                             "checksum_file_b64", "checksum_file_display");
}

static fim_status print_json(verify_run *run) {
    fim_json_writer *w = &run->json;
    yyjson_mut_val *root = yyjson_mut_doc_get_root(w->doc);
    yyjson_mut_val *counts = yyjson_mut_obj_add_obj(w->doc, root, "counts");
    for (int i = 0; i < RESULT_COUNT; i++) {
        fim_json_check(w, yyjson_mut_obj_add_uint(w->doc, counts, results[i].name, run->counts[i]));
    }
    fim_json_check(w, yyjson_mut_obj_add_uint(w->doc, counts, "ignored", run->ignored));
    fim_json_check(w, yyjson_mut_obj_add_int(w->doc, root, "exit_code", run->exit_code));
    fim_json_check(w, yyjson_mut_obj_add_val(w->doc, root, "entries", run->entries));
    char *text;
    size_t size;
    fim_status status = fim_json_finish(w, FIM_OK, &text, &size);
    return fim_print_bytes(status, text, size);
}

static int verify_all(const fim_args *args, const fim_checksums *checksums) {
    verify_run run = {.args = args,
                      .color = fim_use_color(args),
                      .open = {.follow_symlinks = args->follow_symlinks,
                               .include_offline = args->include_offline}};
    bool json = args->format == FIM_FORMAT_JSON;
    fim_status status = fim_hasher_new(&run.hasher);
    if (status == FIM_OK && json) {
        status = start_json(&run);
    }
    for (size_t i = 0; status == FIM_OK && i < checksums->count; i++) {
        status = verify_one(&run, &checksums->items[i]);
    }
    if (status == FIM_OK && run.ignored == checksums->count) {
        fim_print_message(args->checksum_file, "no file was verified");
        run.exit_code = FIM_EXIT_IO; /* a success must mean that something was checked */
    }
    if (status == FIM_OK) {
        status = json ? print_json(&run) : print_summary(&run);
    } else if (json) {
        yyjson_mut_doc_free(run.json.doc);
    }
    fim_hasher_free(run.hasher);
    if (status != FIM_OK) {
        fim_print_message(status == FIM_ERR_IO ? "standard output" : NULL,
                          fim_status_message(status));
        return fim_exit_code_worst(run.exit_code, fim_status_exit_code(status));
    }
    return run.exit_code;
}

/* A signed file must follow stricter rules. On success the caller calls fim_checksums_free. */
static int parse_checksums(const fim_args *args, const fim_baseline_file *file,
                           fim_checksums *checksums) {
    const fim_algorithm *algorithm = args->algorithm_given ? &args->algorithm : NULL;
    if (args->pubkey != NULL) {
        return fim_parse_signed_checksums(file, algorithm, checksums);
    }
    fim_status status = fim_checksums_parse(file->data, file->size, algorithm, checksums);
    if (status != FIM_OK) {
        fim_print_message(file->path, fim_status_message(status));
        return fim_status_exit_code(status);
    }
    if (checksums->count == 0) {
        fim_print_message(file->path, "contains no checksums");
        fim_checksums_free(checksums);
        return FIM_EXIT_BASELINE;
    }
    return FIM_EXIT_OK;
}

static int print_signature(const fim_args *args, const fim_signature_info *signature) {
    if (args->pubkey == NULL || args->quiet || args->format == FIM_FORMAT_JSON) {
        return FIM_EXIT_OK;
    }
    fim_buffer text = {0};
    fim_text_signature(&text, signature);
    fim_buffer_add(&text, "\n");
    fim_status status = fim_buffer_print(&text);
    if (status != FIM_OK) {
        fim_print_message("standard output", fim_status_message(status));
    }
    return fim_status_exit_code(status);
}

int fim_run_verify(const fim_args *args) {
    if (args->checksum_file == NULL) {
        fim_checksum item = {.line = 1, .is_valid = true};
        (void)fim_checksum_from_text(args->hash, &item.algorithm,
                                     item.digest); /* already checked */
        fim_status status = fim_copy_text(args->files[0], &item.name);
        if (status != FIM_OK) {
            fim_print_message(NULL, fim_status_message(status));
            return fim_status_exit_code(status);
        }
        int exit_code = verify_all(args, &(fim_checksums){.items = &item, .count = 1});
        free(item.name);
        return exit_code;
    }

    /* Verifies the signature first, and then parses the same bytes. */
    fim_key *key;
    int exit_code = fim_load_public_key(args->pubkey, &key);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_baseline_file file;
    exit_code = fim_read_baseline(args->checksum_file, key, &file);
    fim_key_free(key);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_checksums checksums;
    exit_code = parse_checksums(args, &file, &checksums);
    if (exit_code == FIM_EXIT_OK) {
        exit_code = print_signature(args, &file.signature);
        if (exit_code == FIM_EXIT_OK) {
            exit_code = verify_all(args, &checksums);
        }
        fim_checksums_free(&checksums);
    }
    fim_baseline_file_free(&file);
    return exit_code;
}
