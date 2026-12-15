/* SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <stdlib.h>

#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "cli/report_file.h"
#include "reporting/csv.h"
#include "reporting/report.h"
#include "reporting/text.h"

/* A validated file of one of the two kinds, and its original bytes. */
typedef struct {
    const char *path;
    char *data;
    size_t size;
    bool is_report;
    fim_baseline baseline; /* empty if is_report */
    fim_report report;     /* empty if not */
} export_input;

static void free_input(export_input *input) {
    free(input->data);
    fim_baseline_free(&input->baseline);
    fim_report_free(&input->report);
}

/* Prints the reason of a failure and returns the exit code. */
static int load_input(const char *path, export_input *input) {
    *input = (export_input){.path = path};
    fim_baseline_file file;
    int exit_code = fim_read_baseline_bytes(path, &file);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    input->data = file.data; /* now owned by input */
    input->size = file.size;
    fim_baseline_error error = {0};
    fim_status status = fim_report_recognise(input->data, input->size, &input->is_report);
    if (status == FIM_OK) {
        status = input->is_report
                     ? fim_report_parse(input->data, input->size, &input->report, &error)
                     : fim_baseline_parse(input->data, input->size, &input->baseline, &error);
    }
    if (status != FIM_OK) {
        fim_print_parse_error(path, input->is_report ? "report" : "baseline", status, &error);
    } else if (input->is_report) {
        /* What a report says about a signature is only a claim, which anyone can edit. */
        input->report.old.signature = (fim_signature_info){0};
        input->report.new.signature = (fim_signature_info){0};
    }
    return fim_status_exit_code(status);
}

static void add_entry(fim_buffer *b, const fim_entry *entry) {
    fim_buffer_format(b, "%-13s", fim_type_name(entry->type));
    fim_buffer_add_name(b, entry->path);
    if (entry->link_target != NULL) {
        fim_buffer_add(b, " -> ");
        fim_buffer_add_name(b, entry->link_target);
    }
    if (entry->status == FIM_ENTRY_ERROR) {
        fim_buffer_format(b, " (error: %s)", fim_status_message(entry->error));
    } else if (entry->status == FIM_ENTRY_SKIPPED) {
        fim_buffer_format(b, " (skipped: %s)",
                          fim_status_message(entry->reason == FIM_SKIP_PLACEHOLDER
                                                 ? FIM_ERR_OFFLINE
                                                 : FIM_ERR_PSEUDO_FS));
    } else if (entry->hash != NULL) {
        fim_buffer_format(b, " (%s)", entry->hash);
    }
    fim_buffer_add(b, "\n");
    for (size_t i = 0; i < entry->stream_count; i++) {
        const fim_stream *stream = &entry->streams[i];
        fim_buffer_format(b, "%-13s", "  stream");
        fim_buffer_add_name(b, stream->name);
        fim_buffer_format(b, " (%" PRIu64 " bytes, %s)\n", stream->size, stream->hash);
    }
}

static void add_text(fim_buffer *b, const export_input *input) {
    if (input->is_report) {
        const fim_report *report = &input->report;
        fim_text_field(b, "Report of:", report->is_diff ? "fim diff" : "fim scan");
        fim_text_field(b, "Started:", report->started);
        fim_text_field(b, "Finished:", report->finished);
        fim_text_field(b, "Host:", report->host);
        fim_text_field(b, "Platform:", fim_platform_name(report->platform));
        fim_text_field(b, "FIM version:", report->fim_version);
        fim_buffer_add(b, "\n");
        fim_text_header(b, report);
        fim_text_findings(b, &report->findings, false);
        fim_text_summary(b, report, false);
        fim_text_warnings(b, report, "");
        fim_text_similar_names(b, report, "");
        return;
    }
    const fim_baseline *baseline = &input->baseline;
    /* Not even looked for: spec section 5.1 names the commands that verify. */
    fim_text_baseline(b, input->path, &(fim_signature_info){0}, baseline);
    fim_buffer_add(b, baseline->entry_count > 0 ? "\n" : "");
    for (size_t i = 0; i < baseline->entry_count; i++) {
        add_entry(b, &baseline->entries[i]);
    }
}

/* Converts the input. *output is NULL to write to standard output. */
static fim_status write_output(const fim_args *args, const export_input *input,
                               fim_output *output) {
    fim_buffer text = {0};
    const char *data = input->data;
    size_t size = input->size;
    if (args->format != FIM_FORMAT_JSON) {
        if (args->format == FIM_FORMAT_TEXT) {
            add_text(&text, input);
        } else if (input->is_report) {
            fim_csv_findings(&text, &input->report.findings);
        } else {
            fim_csv_baseline(&text, &input->baseline);
        }
        data = text.data;
        size = text.size;
    }
    fim_status status = text.status;
    if (status == FIM_OK) {
        status =
            output != NULL ? fim_output_commit(output, data, size) : fim_print_exactly(data, size);
    }
    fim_buffer_free(&text);
    return status;
}

int fim_run_export(const fim_args *args) {
    const char *path = args->files[0];
    fim_output *output = NULL;
    if (args->output != NULL) {
        if (fim_is_same_file(args->output, path)) {
            fim_print_message(args->output, "the output would replace the file that is being read");
            return FIM_EXIT_USAGE;
        }
        fim_status status = fim_output_open(args->output, args->force, FIM_OUTPUT_PRIVATE, &output);
        if (status != FIM_OK) {
            fim_print_message(args->output, fim_status_message(status));
            return fim_status_exit_code(status);
        }
    }
    export_input input;
    int exit_code = load_input(path, &input);
    if (exit_code == FIM_EXIT_OK) {
        fim_status status = write_output(args, &input, output);
        if (status != FIM_OK) {
            fim_print_message(args->output != NULL ? args->output : "standard output",
                              fim_status_message(status));
        }
        exit_code = fim_status_exit_code(status);
    }
    free_input(&input);
    fim_output_close(output);
    return exit_code;
}
