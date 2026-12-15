/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/report_file.h"

#include <stdio.h>
#include <stdlib.h>

#include "cli/baseline_file.h"
#include "cli/output.h"
#include "cli/terminal.h"
#include "reporting/text.h"

/* Finds out which object a path names. Returns false if there is none or it cannot be opened. */
static bool get_identity(const char *path, fim_metadata *metadata) {
    fim_node node;
    if (fim_fs_open_at(NULL, path, &(fim_open_options){.include_offline = true}, &node) != FIM_OK) {
        return false;
    }
    *metadata = node.metadata;
    (void)fim_fs_close(&node); /* only looked at, so nothing can be lost */
    return true;
}

bool fim_is_same_file(const char *a, const char *b) {
    fim_metadata x;
    fim_metadata y;
    return get_identity(a, &x) && get_identity(b, &y) && x.volume == y.volume &&
           x.file_id[0] == y.file_id[0] && x.file_id[1] == y.file_id[1];
}

int fim_open_report_file(const fim_args *args, const char *const *inputs, size_t input_count,
                         fim_output **file) {
    *file = NULL;
    if (args->report == NULL) {
        return FIM_EXIT_OK;
    }
    bool is_input = args->pubkey != NULL && fim_is_same_file(args->report, args->pubkey);
    for (size_t i = 0; !is_input && i < input_count; i++) {
        char *signature = fim_signature_path(inputs[i]);
        if (signature == NULL) {
            fim_print_message(NULL, fim_status_message(FIM_ERR_NO_MEMORY));
            return FIM_EXIT_IO;
        }
        is_input =
            fim_is_same_file(args->report, inputs[i]) || fim_is_same_file(args->report, signature);
        free(signature);
    }
    if (is_input) {
        fim_print_message(args->report, "the report would replace a file that is being read");
        return FIM_EXIT_USAGE;
    }
    fim_status status = fim_output_open(args->report, args->force, FIM_OUTPUT_PRIVATE, file);
    if (status != FIM_OK) {
        fim_print_message(args->report, fim_status_message(status));
    }
    return fim_status_exit_code(status);
}

/* Prints text on standard error, after what is already on standard output. */
static fim_status print_errors(fim_buffer *text) {
    fim_status status = text->status;
    if (status == FIM_OK && text->size > 0) {
        status = fim_flush_stdout();
        (void)fputs(text->data, stderr);
    }
    fim_buffer_free(text);
    return status;
}

fim_status fim_print_report_start(const fim_args *args, const fim_report *report) {
    fim_buffer warnings = {0};
    fim_text_warnings(&warnings, report, "fim: ");
    fim_status status = print_errors(&warnings);
    if (status != FIM_OK || args->format != FIM_FORMAT_TEXT || args->quiet) {
        return status;
    }
    fim_buffer header = {0};
    fim_text_header(&header, report);
    return fim_buffer_print(&header);
}

static fim_status write_file(const fim_report *report, fim_output *file) {
    char *text;
    size_t size;
    fim_status status = fim_report_write(report, false, &text, &size);
    if (status == FIM_OK) {
        status = fim_output_commit(file, text, size);
    }
    free(text);
    return status;
}

static fim_status print_json(const fim_report *report) {
    char *text;
    size_t size;
    fim_status status = fim_report_write(report, true, &text, &size);
    return fim_print_bytes(status, text, size);
}

int fim_complete_report(const fim_args *args, const fim_report *report, fim_output *file) {
    int exit_code = report->exit_code;
    if (file != NULL) {
        fim_status status = write_file(report, file);
        if (status != FIM_OK) {
            fim_print_message(args->report, fim_status_message(status));
            exit_code = fim_exit_code_worst(exit_code, fim_status_exit_code(status));
        }
    }
    fim_status status;
    if (args->format == FIM_FORMAT_JSON) {
        status = print_json(report);
    } else {
        fim_buffer text = {0};
        fim_text_findings(&text, &report->findings, fim_use_color(args));
        fim_text_summary(&text, report, args->quiet);
        status = fim_buffer_print(&text);
    }
    if (status != FIM_OK) {
        fim_print_message("standard output", fim_status_message(status));
        exit_code = fim_exit_code_worst(exit_code, fim_status_exit_code(status));
    }
    fim_buffer warnings = {0};
    fim_text_similar_names(&warnings, report, "fim: ");
    (void)print_errors(&warnings); /* standard output has been checked */
    return exit_code;
}
