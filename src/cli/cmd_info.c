#include <inttypes.h>
#include <stdio.h>

#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"

static fim_status print_baseline(const char *path, const fim_baseline *baseline) {
    const struct {
        const char *label;
        const char *text;
    } fields[] = {{"Baseline:", path},
                  {"ID:", baseline->id},
                  {"Created:", baseline->created},
                  {"Signature:", "not checked"}, /* signatures arrive in Milestone 5 */
                  {"FIM version:", baseline->fim_version},
                  {"Host:", baseline->host},
                  {"Platform:", fim_platform_name(baseline->platform)},
                  {"Root:", baseline->root},
                  {"Algorithm:", fim_algorithm_label(baseline->algorithm)}};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
        fim_status status = fim_print_field(fields[i].label, fields[i].text);
        if (status != FIM_OK) {
            return status;
        }
    }
    fim_status status = fim_print_options(&baseline->options);
    if (status != FIM_OK) {
        return status;
    }
    const fim_baseline_counts *counts = &baseline->counts;
    (void)printf("%-13s%s\n", "Complete:", counts->errors == 0 ? "yes" : "no (PARTIAL baseline)");
    (void)printf("%-13s%zu", "Entries:", baseline->entry_count);
    const char *separator = " (";
    for (int i = 0; i < FIM_TYPE_COUNT; i++) {
        if (counts->by_type[i] > 0) {
            (void)printf("%s%s %" PRIu64, separator, fim_type_name((fim_file_type)i),
                         counts->by_type[i]);
            separator = ", ";
        }
    }
    (void)puts(separator[0] == ',' ? ")" : "");
    fim_print_no_digest(counts);
    return fim_flush_stdout();
}

int fim_run_info(const fim_args *args) {
    fim_baseline baseline;
    int exit_code = fim_load_baseline(args->baseline, &baseline);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_status status = print_baseline(args->baseline, &baseline);
    fim_baseline_free(&baseline);
    if (status != FIM_OK) {
        fim_print_message("standard output", fim_status_message(status));
    }
    return fim_status_exit_code(status);
}
