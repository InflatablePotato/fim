/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/commands.h"

#include <stdio.h>
#include <stdlib.h>

#include "cli/args.h"
#include "cli/output.h"
#include "core/status.h"
#include "crypto/digest.h"
#include "version.h"

/* In two parts, because C does not guarantee longer literals. */
static const char usage_commands[] =
    "Usage:\n"
    "  fim hash [options] [--] <path>...           Print digests of files and directory contents\n"
    "  fim init [options] -o <file> [--] <dir>     Record a directory in a baseline\n"
    "  fim scan [options] -b <baseline>            Compare the directory with its baseline\n"
    "  fim verify [options] --hash <digest> [--] <file>\n"
    "                                              Compare a file with its digest\n"
    "  fim verify [options] --checksum-file <file> Compare files with a list such as SHA256SUMS\n"
    "  fim diff [options] [--] <old> <new>         Compare two baselines\n"
    "  fim info [options] <baseline>               Show what a baseline contains\n"
    "  fim export [options] <baseline|report>      Convert to text, JSON or CSV\n"
    "  fim keygen [options] --out <file>           Create a key pair for signatures\n"
    "  fim sign [options] --key <file> <signed>    Write the signature <signed>.sig\n"
    "  fim check-sig --pubkey <file> <signed>      Verify a signature; <signed> is a baseline or "
    "a\n"
    "                                              checksum file\n"
    "  fim algorithms                              List supported algorithms\n"
    "  fim --version                               Print the version\n"
    "  fim --help                                  Print this help\n"
    "\n"
    "Options for hash and init:\n"
    "  -a, --algorithm <name>   Hash algorithm (default: sha256)\n"
    "  -e, --exclude <pattern>  Skip matching paths inside directories; repeatable\n"
    "      --exclude-icase      Ignore case in exclusion patterns (ASCII letters only)\n"
    "      --follow-symlinks    Follow symbolic links instead of reporting them\n"
    "      --cross-mounts       Enter directories on other filesystems\n"
    "      --max-depth <n>      Enter directories only to this depth; 1 is the directory itself\n"
    "      --include-offline    Read cloud placeholders, which downloads them (Windows)\n"
    "\n"
    "Options for init and export:\n"
    "  -o, --output <file>      Where to write the result (required for init)\n";

static const char usage_options[] =
    "\n"
    "Options for scan:\n"
    "  -b, --baseline <file>    The baseline to compare with (required)\n"
    "      --target <dir>       Scan this directory instead of the one in the baseline\n"
    "  -e, --exclude <pattern>  Also skip these paths; if any match, the scan is incomplete\n"
    "      --exclude-icase      Ignore case in those patterns\n"
    "  -a, --algorithm <name>   Fail unless the baseline uses this algorithm\n"
    "The other settings of a scan are those that the baseline was made with.\n"
    "\n"
    "Options for verify:\n"
    "      --hash <digest>      The expected digest, such as sha256:<hex>\n"
    "      --checksum-file <file>  A file with digests and names, relative to the current "
    "directory\n"
    "      --ignore-missing     Leave out listed files that do not exist\n"
    "  -a, --algorithm <name>   The algorithm of a list that does not name it\n"
    "      --follow-symlinks, --include-offline  As for hash\n"
    "\n"
    "Options for signatures:\n"
    "      --pubkey <file>      Require a valid signature by this key (scan, diff, info,\n"
    "                           check-sig, verify --checksum-file). Without it, signatures are "
    "not\n"
    "                           checked\n"
    "      --expect-id <id>     Accept only the baseline with this ID (scan, info)\n"
    "      --not-before <date>  Accept no older baseline (scan, info); a date or time in UTC\n"
    "      --passphrase-file <file>, --passphrase-env <name>\n"
    "                           Where to read the passphrase of the private key, instead of the\n"
    "                           terminal (keygen, sign)\n"
    "      --no-passphrase      Do not encrypt the private key (keygen)\n"
    "\n"
    "Options for output:\n"
    "  -f, --format <name>      text (default) or json; export also has csv. Not for init\n"
    "      --report <file>      Also write a JSON report of the differences (scan, diff)\n"
    "      --force              Replace an existing output file, report or signature. Not for "
    "keygen\n"
    "  -q, --quiet              Only results and what is needed to judge them (init, scan, verify, "
    "diff)\n"
    "  -v, --verbose            Also list what has not changed (scan, diff)\n"
    "      --no-color           No colours; also if NO_COLOR is set\n"
    "\n"
    "Exclusion patterns work as in .gitignore, except that \"!\" is not supported.\n"
    "On Windows, other programs cannot write to, rename or delete a file while it is being "
    "hashed.\n"
    "\n"
    "Exit codes: 0 success or no differences, 1 differences found, 2 invalid usage,\n"
    "            3 file or I/O error, or not everything was checked,\n"
    "            4 invalid or unexpected baseline, report or checksum file,\n"
    "            5 the signature is missing or not valid, or the passphrase is wrong\n";

static int usage_failure(const fim_args_error *error) {
    char *escaped = NULL;
    if (error->subject != NULL && fim_escape_name(error->subject, &escaped) == FIM_OK) {
        (void)fprintf(stderr, "fim: %s: %s\n", error->message, escaped);
        free(escaped);
    } else {
        (void)fprintf(stderr, "fim: %s\n", error->message);
    }
    (void)fputs("Run 'fim --help' for usage.\n", stderr);
    return FIM_EXIT_USAGE;
}

static fim_status print_algorithms(void) {
    for (int i = 0; i < FIM_ALG_COUNT; i++) {
        fim_algorithm algorithm = (fim_algorithm)i;
        (void)printf("%-8s  %s%s\n", fim_algorithm_name(algorithm), fim_algorithm_label(algorithm),
                     algorithm == FIM_ALG_DEFAULT ? " (default)" : "");
    }
    return fim_flush_stdout();
}

int fim_run(int argc, char **argv) {
    fim_args args;
    fim_args_error error;
    fim_status status = fim_args_parse(argc, argv, &args, &error);
    if (status == FIM_ERR_USAGE) {
        return usage_failure(&error);
    }
    if (status != FIM_OK) {
        (void)fprintf(stderr, "fim: %s\n", fim_status_message(status));
        return fim_status_exit_code(status);
    }

    int exit_code = FIM_EXIT_OK;
    switch (args.command) {
    case FIM_COMMAND_HELP:
        (void)fputs(usage_commands, stdout);
        (void)fputs(usage_options, stdout);
        status = fim_flush_stdout();
        break;
    case FIM_COMMAND_VERSION:
        (void)puts("fim " FIM_VERSION);
        status = fim_flush_stdout();
        break;
    case FIM_COMMAND_ALGORITHMS:
        status = print_algorithms();
        break;
    case FIM_COMMAND_HASH:
        exit_code = fim_run_hash(&args);
        break;
    case FIM_COMMAND_INIT:
        exit_code = fim_run_init(&args);
        break;
    case FIM_COMMAND_SCAN:
        exit_code = fim_run_scan(&args);
        break;
    case FIM_COMMAND_INFO:
        exit_code = fim_run_info(&args);
        break;
    case FIM_COMMAND_VERIFY:
        exit_code = fim_run_verify(&args);
        break;
    case FIM_COMMAND_DIFF:
        exit_code = fim_run_diff(&args);
        break;
    case FIM_COMMAND_EXPORT:
        exit_code = fim_run_export(&args);
        break;
    case FIM_COMMAND_KEYGEN:
        exit_code = fim_run_keygen(&args);
        break;
    case FIM_COMMAND_SIGN:
        exit_code = fim_run_sign(&args);
        break;
    case FIM_COMMAND_CHECK_SIG:
        exit_code = fim_run_check_sig(&args);
        break;
    }
    if (status != FIM_OK) {
        fim_print_error("standard output", status);
        exit_code = fim_status_exit_code(status);
    }

    fim_args_free(&args);
    return exit_code;
}
