#include <stdio.h>

#include "cli/commands.h"
#include "core/interrupt.h"
#include "core/status.h"
#include "fs/fs.h"

int main(int argc, char **argv) {
    fim_status status = fim_fs_init(&argc, &argv);
    if (status != FIM_OK) {
        (void)fprintf(stderr, "fim: command line: %s\n", fim_status_message(status));
        return fim_status_exit_code(status);
    }
    fim_interrupt_init();
    int exit_code = fim_run(argc, argv);
    fim_fs_args_free(argc, argv);
    return exit_code;
}
