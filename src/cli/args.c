/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/args.h"

#include <stdlib.h>
#include <string.h>

#include "core/exclude.h"
#include "crypto/random.h"
#include "verification/checksum_file.h"

typedef enum {
    OPTION_ALGORITHM,
    OPTION_EXCLUDE,
    OPTION_EXCLUDE_ICASE,
    OPTION_FOLLOW_SYMLINKS,
    OPTION_CROSS_MOUNTS,
    OPTION_INCLUDE_OFFLINE,
    OPTION_MAX_DEPTH,
    OPTION_OUTPUT,
    OPTION_FORCE,
    OPTION_BASELINE,
    OPTION_TARGET,
    OPTION_FORMAT,
    OPTION_REPORT,
    OPTION_HASH,
    OPTION_CHECKSUM_FILE,
    OPTION_IGNORE_MISSING,
    OPTION_QUIET,
    OPTION_VERBOSE,
    OPTION_NO_COLOR,
    OPTION_PUBKEY,
    OPTION_KEY,
    OPTION_OUT,
    OPTION_PASSPHRASE_FILE,
    OPTION_PASSPHRASE_ENV,
    OPTION_NO_PASSPHRASE,
    OPTION_EXPECT_ID,
    OPTION_NOT_BEFORE
} option_id;

/* The commands that accept an option. */
enum {
    FOR_HASH = 1,
    FOR_INIT = 2,
    FOR_SCAN = 4,
    FOR_INFO = 8,
    FOR_VERIFY = 16,
    FOR_DIFF = 32,
    FOR_EXPORT = 64,
    FOR_KEYGEN = 128,
    FOR_SIGN = 256,
    FOR_CHECK_SIG = 512,
    FOR_ALL = 1023
};

typedef struct {
    option_id id;
    const char *short_name; /* may be NULL */
    const char *long_name;
    bool has_value;
    unsigned commands;
} option;

static const option options[] = {
    {OPTION_ALGORITHM, "-a", "--algorithm", true, FOR_HASH | FOR_INIT | FOR_SCAN | FOR_VERIFY},
    {OPTION_EXCLUDE, "-e", "--exclude", true, FOR_HASH | FOR_INIT | FOR_SCAN},
    {OPTION_EXCLUDE_ICASE, NULL, "--exclude-icase", false, FOR_HASH | FOR_INIT | FOR_SCAN},
    {OPTION_FOLLOW_SYMLINKS, NULL, "--follow-symlinks", false, FOR_HASH | FOR_INIT | FOR_VERIFY},
    {OPTION_CROSS_MOUNTS, NULL, "--cross-mounts", false, FOR_HASH | FOR_INIT},
    {OPTION_INCLUDE_OFFLINE, NULL, "--include-offline", false, FOR_HASH | FOR_INIT | FOR_VERIFY},
    {OPTION_MAX_DEPTH, NULL, "--max-depth", true, FOR_HASH | FOR_INIT},
    {OPTION_OUTPUT, "-o", "--output", true, FOR_INIT | FOR_EXPORT},
    {OPTION_FORCE, NULL, "--force", false, FOR_INIT | FOR_SCAN | FOR_DIFF | FOR_EXPORT | FOR_SIGN},
    {OPTION_BASELINE, "-b", "--baseline", true, FOR_SCAN},
    {OPTION_TARGET, NULL, "--target", true, FOR_SCAN},
    {OPTION_FORMAT, "-f", "--format", true,
     FOR_HASH | FOR_SCAN | FOR_INFO | FOR_VERIFY | FOR_DIFF | FOR_EXPORT},
    {OPTION_REPORT, NULL, "--report", true, FOR_SCAN | FOR_DIFF},
    {OPTION_HASH, NULL, "--hash", true, FOR_VERIFY},
    {OPTION_CHECKSUM_FILE, NULL, "--checksum-file", true, FOR_VERIFY},
    {OPTION_IGNORE_MISSING, NULL, "--ignore-missing", false, FOR_VERIFY},
    {OPTION_QUIET, "-q", "--quiet", false, FOR_INIT | FOR_SCAN | FOR_VERIFY | FOR_DIFF},
    {OPTION_VERBOSE, "-v", "--verbose", false, FOR_SCAN | FOR_DIFF},
    {OPTION_NO_COLOR, NULL, "--no-color", false, FOR_ALL},
    {OPTION_PUBKEY, NULL, "--pubkey", true,
     FOR_SCAN | FOR_DIFF | FOR_INFO | FOR_CHECK_SIG | FOR_VERIFY},
    {OPTION_KEY, NULL, "--key", true, FOR_SIGN},
    {OPTION_OUT, NULL, "--out", true, FOR_KEYGEN},
    {OPTION_PASSPHRASE_FILE, NULL, "--passphrase-file", true, FOR_KEYGEN | FOR_SIGN},
    {OPTION_PASSPHRASE_ENV, NULL, "--passphrase-env", true, FOR_KEYGEN | FOR_SIGN},
    {OPTION_NO_PASSPHRASE, NULL, "--no-passphrase", false, FOR_KEYGEN},
    {OPTION_EXPECT_ID, NULL, "--expect-id", true, FOR_SCAN | FOR_INFO},
    {OPTION_NOT_BEFORE, NULL, "--not-before", true, FOR_SCAN | FOR_INFO},
};

static const struct {
    const char *word;
    fim_command command;
    unsigned flag; /* 0 if the command takes no arguments at all */
} commands[] = {
    {"--help", FIM_COMMAND_HELP, 0},
    {"--version", FIM_COMMAND_VERSION, 0},
    {"algorithms", FIM_COMMAND_ALGORITHMS, 0},
    {"hash", FIM_COMMAND_HASH, FOR_HASH},
    {"init", FIM_COMMAND_INIT, FOR_INIT},
    {"scan", FIM_COMMAND_SCAN, FOR_SCAN},
    {"info", FIM_COMMAND_INFO, FOR_INFO},
    {"verify", FIM_COMMAND_VERIFY, FOR_VERIFY},
    {"diff", FIM_COMMAND_DIFF, FOR_DIFF},
    {"export", FIM_COMMAND_EXPORT, FOR_EXPORT},
    {"keygen", FIM_COMMAND_KEYGEN, FOR_KEYGEN},
    {"sign", FIM_COMMAND_SIGN, FOR_SIGN},
    {"check-sig", FIM_COMMAND_CHECK_SIG, FOR_CHECK_SIG},
};

static fim_status usage_error(fim_args_error *error, const char *message, const char *subject) {
    error->message = message;
    error->subject = subject;
    return FIM_ERR_USAGE;
}

static fim_status parse_command(const char *word, fim_args *args, unsigned *flag,
                                fim_args_error *error) {
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++) {
        if (strcmp(word, commands[i].word) == 0) {
            args->command = commands[i].command;
            *flag = commands[i].flag;
            return FIM_OK;
        }
    }
    return usage_error(error, word[0] == '-' ? "unknown option" : "unknown command", word);
}

/*
 * Finds the option in argv[*index] and its value, written "-x value", "--name value" or
 * "--name=value". Moves *index to the last argument used.
 */
static fim_status find_option(int argc, char **argv, int *index, const option **found,
                              const char **value, fim_args_error *error) {
    const char *arg = argv[*index];
    *value = NULL;
    for (size_t i = 0; i < sizeof options / sizeof options[0]; i++) {
        const option *candidate = &options[i];
        size_t length = strlen(candidate->long_name);
        *found = candidate;
        if (candidate->has_value && strncmp(arg, candidate->long_name, length) == 0 &&
            arg[length] == '=') {
            *value = arg + length + 1;
            return FIM_OK;
        }
        if (strcmp(arg, candidate->long_name) != 0 &&
            (candidate->short_name == NULL || strcmp(arg, candidate->short_name) != 0)) {
            continue;
        }
        if (candidate->has_value) {
            if (*index + 1 == argc) {
                return usage_error(error, "missing value for option", arg);
            }
            *value = argv[++*index];
        }
        return FIM_OK;
    }
    return usage_error(error, "unknown option", arg);
}

/* Accepts only digits, so that signs, spaces and other bases are errors. */
static bool parse_depth(const char *text, uint32_t *depth) {
    uint64_t number = 0;
    for (const char *c = text; *c != '\0'; c++) {
        if (*c < '0' || *c > '9') {
            return false;
        }
        number = 10 * number + (uint64_t)(*c - '0');
        if (number > UINT32_MAX) {
            return false;
        }
    }
    *depth = (uint32_t)number;
    return number > 0; /* also rejects an empty text */
}

/* Accepts a time as FIM writes it, or a date, which means its first second. */
static bool parse_time(const char *text, char time[FIM_TIME_TEXT_SIZE]) {
    static const char midnight[] = "T00:00:00Z";
    enum { DATE_LENGTH = FIM_TIME_TEXT_SIZE - sizeof midnight };
    char full[FIM_TIME_TEXT_SIZE] = "";
    size_t length = strlen(text);
    if (length == DATE_LENGTH) {
        memcpy(full, text, length);
        memcpy(full + length, midnight, sizeof midnight);
    } else if (length < sizeof full) {
        memcpy(full, text, length + 1);
    }
    if (!fim_time_text_is_valid(full)) {
        return false;
    }
    memcpy(time, full, sizeof full);
    return true;
}

static bool parse_format(const char *name, fim_format *format) {
    static const char *const names[] = {
        [FIM_FORMAT_TEXT] = "text", [FIM_FORMAT_JSON] = "json", [FIM_FORMAT_CSV] = "csv"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (strcmp(name, names[i]) == 0) {
            *format = (fim_format)i;
            return true;
        }
    }
    return false;
}

static fim_status apply_option(option_id id, const char *value, fim_args *args,
                               fim_args_error *error) {
    switch (id) {
    case OPTION_ALGORITHM:
        if (fim_algorithm_from_name(value, &args->algorithm) != FIM_OK) {
            return usage_error(error, "unknown algorithm", value);
        }
        args->algorithm_given = true;
        break;
    case OPTION_EXCLUDE: {
        fim_status status = fim_exclude_check(value);
        if (status != FIM_OK) {
            return status == FIM_ERR_USAGE ? usage_error(error, "invalid exclusion pattern", value)
                                           : status;
        }
        args->excludes[args->exclude_count++] = value;
        break;
    }
    case OPTION_EXCLUDE_ICASE:
        args->exclude_ignore_case = true;
        break;
    case OPTION_FOLLOW_SYMLINKS:
        args->follow_symlinks = true;
        break;
    case OPTION_CROSS_MOUNTS:
        args->cross_mounts = true;
        break;
    case OPTION_INCLUDE_OFFLINE:
        args->include_offline = true;
        break;
    case OPTION_MAX_DEPTH:
        if (!parse_depth(value, &args->max_depth)) {
            return usage_error(error, "invalid depth (must be a number from 1)", value);
        }
        break;
    case OPTION_OUTPUT:
        args->output = value;
        break;
    case OPTION_FORCE:
        args->force = true;
        break;
    case OPTION_BASELINE:
        args->baseline = value;
        break;
    case OPTION_TARGET:
        args->target = value;
        break;
    case OPTION_FORMAT:
        if (!parse_format(value, &args->format)) {
            return usage_error(error, "unknown format", value);
        }
        break;
    case OPTION_REPORT:
        args->report = value;
        break;
    case OPTION_HASH:
        args->hash = value;
        break;
    case OPTION_CHECKSUM_FILE:
        args->checksum_file = value;
        break;
    case OPTION_IGNORE_MISSING:
        args->ignore_missing = true;
        break;
    case OPTION_QUIET:
        args->quiet = true;
        break;
    case OPTION_VERBOSE:
        args->verbose = true;
        break;
    case OPTION_NO_COLOR:
        args->no_color = true;
        break;
    case OPTION_PUBKEY:
        args->pubkey = value;
        break;
    case OPTION_KEY:
        args->key = value;
        break;
    case OPTION_OUT:
        args->output = value;
        break;
    case OPTION_PASSPHRASE_FILE:
        args->passphrase_file = value;
        break;
    case OPTION_PASSPHRASE_ENV:
        args->passphrase_env = value;
        break;
    case OPTION_NO_PASSPHRASE:
        args->no_passphrase = true;
        break;
    case OPTION_EXPECT_ID:
        if (!fim_uuid_text_is_valid(value)) {
            return usage_error(error, "invalid baseline ID", value);
        }
        args->expect_id = value;
        break;
    case OPTION_NOT_BEFORE:
        if (!parse_time(value, args->not_before)) {
            return usage_error(
                error, "invalid date (must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ, in UTC)", value);
        }
        break;
    }
    return FIM_OK;
}

static fim_status parse_arguments(int argc, char **argv, unsigned command, fim_args *args,
                                  fim_args_error *error) {
    bool options_ended = false;

    for (int i = 2; i < argc; i++) {
        const char *arg = argv[i];

        /* A lone "-" is an ordinary file name. */
        if (options_ended || arg[0] != '-' || arg[1] == '\0') {
            args->files[args->file_count++] = arg;
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            options_ended = true;
            continue;
        }
        const option *found;
        const char *value;
        fim_status status = find_option(argc, argv, &i, &found, &value, error);
        if (status == FIM_OK && (found->commands & command) == 0) {
            /* A scan must use the settings that the baseline was made with. */
            bool from_baseline = command == FOR_SCAN && (found->commands & FOR_INIT) != 0 &&
                                 (found->commands & FOR_HASH) != 0;
            status = usage_error(error,
                                 from_baseline ? "option is taken from the baseline"
                                               : "option not accepted by this command",
                                 arg);
        }
        if (status == FIM_OK) {
            status = apply_option(found->id, value, args, error);
        }
        if (status != FIM_OK) {
            return status;
        }
    }
    return FIM_OK;
}

static fim_status check_verify(const fim_args *args, fim_args_error *error) {
    if ((args->hash == NULL) == (args->checksum_file == NULL)) {
        return usage_error(error, "give either --hash or --checksum-file", NULL);
    }
    if (args->hash == NULL) {
        return FIM_OK;
    }
    fim_algorithm algorithm;
    char digest[FIM_DIGEST_TEXT_SIZE];
    if (!fim_checksum_from_text(args->hash, &algorithm, digest)) {
        return usage_error(error, "invalid digest (must be like sha256:<hex>)", args->hash);
    }
    if (args->algorithm_given && args->algorithm != algorithm) {
        return usage_error(error, "the digest is for another algorithm", args->hash);
    }
    if (args->ignore_missing) {
        return usage_error(error, "--ignore-missing needs --checksum-file", NULL);
    }
    if (args->pubkey != NULL) { /* nothing that could have a signature */
        return usage_error(error, "--pubkey needs --checksum-file", NULL);
    }
    return FIM_OK;
}

/* What the commands that work with keys need. */
static fim_status check_keys(const fim_args *args, fim_args_error *error) {
    if (args->command == FIM_COMMAND_KEYGEN && args->output == NULL) {
        return usage_error(error, "no output file given (use --out)", NULL);
    }
    if (args->command == FIM_COMMAND_SIGN && args->key == NULL) {
        return usage_error(error, "no private key given (use --key)", NULL);
    }
    if (args->command == FIM_COMMAND_CHECK_SIG && args->pubkey == NULL) {
        return usage_error(error, "no public key given (use --pubkey)", NULL);
    }
    int sources = (args->passphrase_file != NULL) + (args->passphrase_env != NULL) +
                  (args->no_passphrase ? 1 : 0);
    if (sources > 1) {
        return usage_error(error, "the passphrase options exclude each other", NULL);
    }
    return FIM_OK;
}

/* Checks what a command needs, once everything has been parsed. */
static fim_status check_arguments(fim_args *args, fim_args_error *error) {
    size_t limit = 1;
    const char *missing = NULL;
    switch (args->command) {
    case FIM_COMMAND_INIT:
        missing = "no directory given";
        break;
    case FIM_COMMAND_INFO:
        missing = "no baseline given";
        break;
    case FIM_COMMAND_SIGN:
    case FIM_COMMAND_CHECK_SIG:
        missing = "no baseline or checksum file given";
        break;
    case FIM_COMMAND_EXPORT:
        missing = "no baseline or report given";
        break;
    case FIM_COMMAND_SCAN:
    case FIM_COMMAND_KEYGEN:
        limit = 0;
        break;
    case FIM_COMMAND_DIFF:
        if (args->file_count < 2) {
            return usage_error(error, "two baselines are needed", NULL);
        }
        limit = 2;
        break;
    case FIM_COMMAND_VERIFY:
        missing = args->checksum_file == NULL ? "no file given" : NULL;
        limit = args->checksum_file == NULL ? 1 : 0;
        break;
    default:
        missing = "no files given";
        limit = SIZE_MAX;
        break;
    }
    if (missing != NULL && args->file_count == 0) {
        return usage_error(error, missing, NULL);
    }
    if (args->file_count > limit) {
        return usage_error(error, "unexpected argument", args->files[limit]);
    }
    if (args->command == FIM_COMMAND_INIT && args->output == NULL) {
        return usage_error(error, "no output file given (use --output)", NULL);
    }
    if (args->command == FIM_COMMAND_VERIFY) {
        fim_status status = check_verify(args, error);
        if (status != FIM_OK) {
            return status;
        }
    }
    if (args->command == FIM_COMMAND_SCAN && args->baseline == NULL) {
        return usage_error(error, "no baseline given (use --baseline)", NULL);
    }
    if (args->quiet && args->verbose) {
        return usage_error(error, "--quiet and --verbose exclude each other", NULL);
    }
    if (args->format == FIM_FORMAT_CSV && args->command != FIM_COMMAND_EXPORT) {
        return usage_error(error, "this command cannot write the format", "csv");
    }
    if (args->command == FIM_COMMAND_INFO || args->command == FIM_COMMAND_SIGN ||
        args->command == FIM_COMMAND_CHECK_SIG) {
        args->baseline = args->files[0];
    }
    return check_keys(args, error);
}

fim_status fim_args_parse(int argc, char **argv, fim_args *args, fim_args_error *error) {
    *args = (fim_args){.command = FIM_COMMAND_HELP, .algorithm = FIM_ALG_DEFAULT};
    *error = (fim_args_error){0};

    if (argc < 2) {
        return usage_error(error, "no command given", NULL);
    }
    unsigned command = 0;
    fim_status status = parse_command(argv[1], args, &command, error);
    if (status != FIM_OK) {
        return status;
    }
    if (command == 0) {
        return argc > 2 ? usage_error(error, "unexpected argument", argv[2]) : FIM_OK;
    }

    args->files = calloc((size_t)argc, sizeof *args->files);
    args->excludes = calloc((size_t)argc, sizeof *args->excludes);
    if (args->files == NULL || args->excludes == NULL) {
        fim_args_free(args);
        return FIM_ERR_NO_MEMORY;
    }
    status = parse_arguments(argc, argv, command, args, error);
    if (status == FIM_OK) {
        status = check_arguments(args, error);
    }
    if (status != FIM_OK) {
        fim_args_free(args);
    }
    return status;
}

void fim_args_free(fim_args *args) {
    free(args->files);
    args->files = NULL;
    args->file_count = 0;
    free(args->excludes);
    args->excludes = NULL;
    args->exclude_count = 0;
}
