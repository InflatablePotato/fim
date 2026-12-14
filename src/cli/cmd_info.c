/* SPDX-License-Identifier: Apache-2.0 */
#include "baseline/json.h"
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "reporting/report_json.h"
#include "reporting/text.h"

static fim_status print_json(const char *file, const fim_signature_info *signature,
                             const fim_baseline *baseline) {
    fim_json_writer w;
    yyjson_mut_val *root;
    yyjson_mut_val *object = NULL;
    fim_status status = fim_json_start(&w, "fim-info", &root);
    char *copy = NULL;
    if (status == FIM_OK) {
        status = fim_copy_text(file, &copy);
    }
    if (status == FIM_OK) {
        const fim_report_source source = {
            .file = copy, .baseline = baseline, .signature = *signature};
        status = fim_report_add_source(&w, root, "baseline", &source, &object);
    }
    if (status == FIM_OK) {
        fim_json_check(&w,
                       yyjson_mut_obj_add_str(w.doc, object, "fim_version", baseline->fim_version));
        fim_json_check(&w, yyjson_mut_obj_add_str(w.doc, object, "host", baseline->host));
        fim_json_check(&w, yyjson_mut_obj_add_bool(w.doc, object, "scan_complete",
                                                   baseline->counts.errors == 0));
        fim_json_add_counts(&w, object, &baseline->counts);
    }
    char *text;
    size_t size;
    status = fim_json_finish(&w, status, &text, &size);
    free(copy);
    return fim_print_bytes(status, text, size);
}

int fim_run_info(const fim_args *args) {
    fim_signature_info signature;
    fim_baseline baseline;
    int exit_code = fim_load_baseline(args, &signature, &baseline);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_status status;
    if (args->format == FIM_FORMAT_JSON) {
        status = print_json(args->baseline, &signature, &baseline);
    } else {
        fim_buffer text = {0};
        fim_text_baseline(&text, args->baseline, &signature, &baseline);
        status = fim_buffer_print(&text);
    }
    fim_baseline_free(&baseline);
    if (status != FIM_OK) {
        fim_print_message("standard output", fim_status_message(status));
    }
    return fim_status_exit_code(status);
}
