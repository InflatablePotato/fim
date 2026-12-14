/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/baseline_file.h"
#include "cli/commands.h"
#include "cli/output.h"
#include "reporting/text.h"

int fim_run_check_sig(const fim_args *args) {
    fim_key *key;
    int exit_code = fim_load_public_key(args->pubkey, &key);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_baseline_file file;
    exit_code = fim_read_baseline(args->baseline, key, &file);
    fim_key_free(key);
    if (exit_code != FIM_EXIT_OK) {
        return exit_code;
    }
    fim_buffer text = {0};
    fim_text_field(&text, "File:", args->baseline);
    fim_text_field(&text, "Signature:", "valid");
    fim_text_field(&text, "Key:", file.signature.key_fingerprint);
    fim_baseline_file_free(&file);
    fim_status status = fim_buffer_print(&text);
    if (status != FIM_OK) {
        fim_print_message("standard output", fim_status_message(status));
    }
    return fim_status_exit_code(status);
}
