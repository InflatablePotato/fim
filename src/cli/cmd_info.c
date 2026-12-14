#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "reporting/text.h"

int fim_run_info(const fim_args *args) {
    fim_baseline baseline;
    int exit_code = fim_load_baseline(args->baseline, &baseline);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_buffer text = {0};
    fim_text_baseline(&text, args->baseline, &baseline);
    fim_baseline_free(&baseline);
    fim_status status = fim_buffer_print(&text);
    if (status != FIM_OK) {
        fim_print_message("standard output", fim_status_message(status));
    }
    return fim_status_exit_code(status);
}
