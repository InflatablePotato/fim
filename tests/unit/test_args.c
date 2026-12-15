/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/args.h"
#include "test.h"

#define PARSE(...)                                                                                 \
    parse((char *[]){"fim", __VA_ARGS__},                                                          \
          (int)(sizeof((char *[]){"fim", __VA_ARGS__}) / sizeof(char *)))

static fim_args args;
static fim_args_error error;

static fim_status parse(char **argv, int argc) {
    fim_args_free(&args);
    return fim_args_parse(argc, argv, &args, &error);
}

static void check_usage_error(fim_status status, const char *message, const char *subject) {
    CHECK(status == FIM_ERR_USAGE);
    CHECK(args.files == NULL && args.excludes == NULL);
    CHECK_STR(error.message, message);
    if (subject == NULL) {
        CHECK(error.subject == NULL);
    } else {
        CHECK_STR(error.subject, subject);
    }
}

static void test_commands(void) {
    CHECK(PARSE("--help") == FIM_OK && args.command == FIM_COMMAND_HELP);
    CHECK(PARSE("--version") == FIM_OK && args.command == FIM_COMMAND_VERSION);
    CHECK(PARSE("algorithms") == FIM_OK && args.command == FIM_COMMAND_ALGORITHMS);

    char *no_arguments[] = {"fim"};
    check_usage_error(parse(no_arguments, 1), "no command given", NULL);
    check_usage_error(parse(no_arguments, 0), "no command given", NULL);
    check_usage_error(PARSE("frobnicate"), "unknown command", "frobnicate");
    check_usage_error(PARSE("--frobnicate"), "unknown option", "--frobnicate");
    check_usage_error(PARSE("algorithms", "x"), "unexpected argument", "x");
}

static void test_hash(void) {
    CHECK(PARSE("hash", "one") == FIM_OK);
    CHECK(args.command == FIM_COMMAND_HASH);
    CHECK(args.algorithm == FIM_ALG_SHA256);
    CHECK(!args.follow_symlinks);
    CHECK(args.file_count == 1);
    CHECK_STR(args.files[0], "one");

    CHECK(PARSE("hash", "-a", "sha512", "one") == FIM_OK && args.algorithm == FIM_ALG_SHA512);
    CHECK(PARSE("hash", "--algorithm", "sha512", "one") == FIM_OK &&
          args.algorithm == FIM_ALG_SHA512);
    CHECK(PARSE("hash", "--algorithm=sha512", "one") == FIM_OK && args.algorithm == FIM_ALG_SHA512);

    /* Options may follow files; after "--" everything is a file. */
    CHECK(PARSE("hash", "one", "--follow-symlinks", "-", "--", "-a", "--") == FIM_OK);
    CHECK(args.follow_symlinks);
    CHECK(args.file_count == 4);
    CHECK_STR(args.files[0], "one");
    CHECK_STR(args.files[1], "-");
    CHECK_STR(args.files[2], "-a");
    CHECK_STR(args.files[3], "--");
}

static void test_hash_traversal_options(void) {
    CHECK(PARSE("hash", "one") == FIM_OK);
    CHECK(!args.cross_mounts && !args.include_offline && !args.exclude_ignore_case &&
          args.exclude_count == 0);

    CHECK(PARSE("hash", "-e", "*.log", "--cross-mounts", "one", "--exclude", "a/", "--exclude=-x",
                "--exclude-icase", "--include-offline") == FIM_OK);
    CHECK(args.include_offline);
    CHECK(args.cross_mounts && args.exclude_ignore_case);
    CHECK(args.file_count == 1);
    CHECK(args.exclude_count == 3);
    CHECK_STR(args.excludes[0], "*.log");
    CHECK_STR(args.excludes[1], "a/");
    CHECK_STR(args.excludes[2], "-x");

    check_usage_error(PARSE("hash", "one", "-e"), "missing value for option", "-e");
    check_usage_error(PARSE("hash", "-e", "!a", "one"), "invalid exclusion pattern", "!a");
    check_usage_error(PARSE("hash", "--exclude=", "one"), "invalid exclusion pattern", "");
}

static void test_max_depth(void) {
    CHECK(PARSE("hash", "one") == FIM_OK && args.max_depth == 0);
    CHECK(PARSE("hash", "--max-depth", "7", "one") == FIM_OK && args.max_depth == 7);
    CHECK(PARSE("hash", "--max-depth=4294967295", "one") == FIM_OK && args.max_depth == UINT32_MAX);
    static char *const invalid[] = {
        "", "0", "-1", "+1", " 1", "1 ", "0x1", "4294967296", "99999999999999999999999999"};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        check_usage_error(PARSE("hash", "--max-depth", invalid[i], "one"),
                          "invalid depth (must be a number from 1)", invalid[i]);
    }
    check_usage_error(PARSE("hash", "one", "--max-depth"), "missing value for option",
                      "--max-depth");
}

static void test_baseline_commands(void) {
    CHECK(PARSE("init", "dir", "-o", "x.fim") == FIM_OK && args.command == FIM_COMMAND_INIT);
    CHECK_STR(args.output, "x.fim");
    CHECK_STR(args.files[0], "dir");
    CHECK(!args.force && !args.algorithm_given);
    CHECK(PARSE("init", "--output=x.fim", "--force", "-a", "sha512", "-e", "*.log",
                "--exclude-icase", "--follow-symlinks", "--cross-mounts", "--include-offline",
                "--max-depth", "2", "dir") == FIM_OK);
    CHECK(args.force && args.algorithm_given && args.algorithm == FIM_ALG_SHA512);
    CHECK(args.exclude_count == 1 && args.exclude_ignore_case && args.follow_symlinks &&
          args.cross_mounts && args.include_offline && args.max_depth == 2);
    check_usage_error(PARSE("init", "dir"), "no output file given (use --output)", NULL);
    check_usage_error(PARSE("init", "-o", "x"), "no directory given", NULL);
    check_usage_error(PARSE("init", "-o", "x", "a", "b"), "unexpected argument", "b");
    check_usage_error(PARSE("init", "-b", "x", "a"), "option not accepted by this command", "-b");

    CHECK(PARSE("scan", "-b", "x.fim", "--target", "dir", "-e", "a", "--exclude-icase", "-a",
                "sha256") == FIM_OK);
    CHECK(args.command == FIM_COMMAND_SCAN && args.algorithm_given && args.exclude_count == 1);
    CHECK_STR(args.baseline, "x.fim");
    CHECK_STR(args.target, "dir");
    check_usage_error(PARSE("scan"), "no baseline given (use --baseline)", NULL);
    check_usage_error(PARSE("scan", "-b", "x", "dir"), "unexpected argument", "dir");
    CHECK(args.format == FIM_FORMAT_TEXT && args.report == NULL);
    CHECK(PARSE("scan", "-b", "x", "-f", "json", "--report", "r.json", "--force") == FIM_OK);
    CHECK(args.format == FIM_FORMAT_JSON && args.force);
    CHECK_STR(args.report, "r.json");
    CHECK(PARSE("scan", "-b", "x", "--format=text") == FIM_OK && args.format == FIM_FORMAT_TEXT);
    check_usage_error(PARSE("scan", "-b", "x", "-f", "xml"), "unknown format", "xml");
    check_usage_error(PARSE("scan", "-b", "x", "-f", "csv"), "this command cannot write the format",
                      "csv");
    check_usage_error(PARSE("scan", "-b", "x", "-o", "y"), "option not accepted by this command",
                      "-o");
    check_usage_error(PARSE("init", "-o", "x", "a", "--format", "json"),
                      "option not accepted by this command", "--format");
    static char *const recorded[] = {"--follow-symlinks", "--cross-mounts", "--include-offline"};
    for (size_t i = 0; i < sizeof recorded / sizeof recorded[0]; i++) {
        check_usage_error(PARSE("scan", "-b", "x", recorded[i]),
                          "option is taken from the baseline", recorded[i]);
    }
    check_usage_error(PARSE("scan", "-b", "x", "--max-depth=1"),
                      "option is taken from the baseline", "--max-depth=1");

    CHECK(PARSE("scan", "-b", "x", "-q", "--no-color") == FIM_OK);
    CHECK(args.quiet && !args.verbose && args.no_color);
    CHECK(PARSE("diff", "a", "b", "--verbose") == FIM_OK && args.verbose && !args.no_color);
    check_usage_error(PARSE("scan", "-b", "x", "-q", "-v"),
                      "--quiet and --verbose exclude each other", NULL);
    check_usage_error(PARSE("init", "-o", "x", "a", "-v"), "option not accepted by this command",
                      "-v");
    CHECK(PARSE("hash", "--no-color", "x") == FIM_OK && args.no_color);

    CHECK(PARSE("info", "x.fim") == FIM_OK && args.command == FIM_COMMAND_INFO);
    CHECK_STR(args.baseline, "x.fim");
    check_usage_error(PARSE("info"), "no baseline given", NULL);
    CHECK(PARSE("diff", "a", "b", "--report=r", "--force", "-f", "json") == FIM_OK);
    CHECK(args.command == FIM_COMMAND_DIFF && args.file_count == 2);
    CHECK(PARSE("export", "a", "-f", "csv", "-o", "b", "--force") == FIM_OK);
    CHECK(args.command == FIM_COMMAND_EXPORT && args.format == FIM_FORMAT_CSV && args.force);
    check_usage_error(PARSE("export"), "no baseline or report given", NULL);
    check_usage_error(PARSE("diff", "a"), "two baselines are needed", NULL);
    check_usage_error(PARSE("diff", "a", "b", "c"), "unexpected argument", "c");
    check_usage_error(PARSE("diff", "a", "b", "-e", "x"), "option not accepted by this command",
                      "-e");
    check_usage_error(PARSE("info", "x", "y"), "unexpected argument", "y");
    check_usage_error(PARSE("hash", "--force", "x"), "option not accepted by this command",
                      "--force");
}

static void test_signing_commands(void) {
#define ID "4f1c9a2e-7b3d-4e8a-9c21-5d6e7f8a9b0c"
#define HEX "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    CHECK(PARSE("keygen", "--out", "a.key") == FIM_OK && args.command == FIM_COMMAND_KEYGEN);
    CHECK_STR(args.output, "a.key");
    CHECK(!args.no_passphrase && args.passphrase_file == NULL && args.passphrase_env == NULL);
    CHECK(PARSE("keygen", "--out=a", "--no-passphrase") == FIM_OK && args.no_passphrase);
    CHECK(PARSE("sign", "b", "--key", "k", "--passphrase-file", "p", "--force") == FIM_OK);
    CHECK(args.command == FIM_COMMAND_SIGN && args.force);
    CHECK_STR(args.baseline, "b");
    CHECK_STR(args.key, "k");
    CHECK_STR(args.passphrase_file, "p");
    CHECK(PARSE("sign", "b", "--key", "k", "--passphrase-env=P") == FIM_OK);
    CHECK_STR(args.passphrase_env, "P");
    CHECK(PARSE("check-sig", "b", "--pubkey", "p") == FIM_OK);
    CHECK(args.command == FIM_COMMAND_CHECK_SIG);
    CHECK_STR(args.pubkey, "p");
    CHECK_STR(args.baseline, "b");
    CHECK(PARSE("diff", "a", "b", "--pubkey", "p") == FIM_OK);
    CHECK_STR(args.pubkey, "p");

    check_usage_error(PARSE("keygen"), "no output file given (use --out)", NULL);
    check_usage_error(PARSE("keygen", "--out", "a", "b"), "unexpected argument", "b");
    check_usage_error(PARSE("sign", "b"), "no private key given (use --key)", NULL);
    check_usage_error(PARSE("sign", "--key", "k"), "no baseline or checksum file given", NULL);
    check_usage_error(PARSE("check-sig", "b"), "no public key given (use --pubkey)", NULL);
    CHECK(PARSE("verify", "--checksum-file", "s", "--pubkey", "p") == FIM_OK);
    CHECK_STR(args.pubkey, "p");
    check_usage_error(PARSE("verify", "--hash", "sha256:" HEX, "--pubkey", "p", "f"),
                      "--pubkey needs --checksum-file", NULL);
    const char *exclusive = "the passphrase options exclude each other";
    check_usage_error(
        PARSE("sign", "b", "--key", "k", "--passphrase-env", "P", "--passphrase-file", "p"),
        exclusive, NULL);
    check_usage_error(PARSE("keygen", "--out", "a", "--no-passphrase", "--passphrase-env", "P"),
                      exclusive, NULL);
    const char *other = "option not accepted by this command";
    check_usage_error(PARSE("keygen", "--out", "a", "--force"), other, "--force");
    check_usage_error(PARSE("sign", "b", "--key", "k", "--no-passphrase"), other,
                      "--no-passphrase");
    check_usage_error(PARSE("export", "b", "--pubkey", "p"), other, "--pubkey");
    check_usage_error(PARSE("diff", "a", "b", "--expect-id", ID), other, "--expect-id");
    check_usage_error(PARSE("diff", "a", "b", "--not-before=2026-01-01"), other,
                      "--not-before=2026-01-01");
    check_usage_error(PARSE("scan", "-b", "b", "--require-signature"), "unknown option",
                      "--require-signature");
    check_usage_error(PARSE("sign", "b", "--key", "k", "--passphrase", "x"), "unknown option",
                      "--passphrase");

    CHECK(PARSE("info", "b") == FIM_OK && args.expect_id == NULL && args.not_before[0] == '\0');
    CHECK(PARSE("info", "b", "--expect-id", ID, "--not-before", "2026-12-12") == FIM_OK);
    CHECK_STR(args.expect_id, ID);
    CHECK_STR(args.not_before, "2026-12-12T00:00:00Z");
    CHECK(PARSE("scan", "-b", "b", "--not-before", "2026-12-12T21:00:01Z") == FIM_OK);
    CHECK_STR(args.not_before, "2026-12-12T21:00:01Z");
    static char *const ids[] = {"", "4f1c9a2e", "4F1C9A2E-7b3d-4e8a-9c21-5d6e7f8a9b0c", ID "0"};
    for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++) {
        check_usage_error(PARSE("info", "b", "--expect-id", ids[i]), "invalid baseline ID", ids[i]);
    }
    static char *const times[] = {"",           "yesterday",           "2026-13-01",
                                  "2026-02-32", "2026-12-12T21:00:00", "2026-12-12T21:00:00+01:00",
                                  "12-12-2026"};
    for (size_t i = 0; i < sizeof times / sizeof times[0]; i++) {
        check_usage_error(PARSE("info", "b", "--not-before", times[i]),
                          "invalid date (must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ, in UTC)",
                          times[i]);
    }
}

static void test_hash_errors(void) {
    check_usage_error(PARSE("hash"), "no files given", NULL);
    check_usage_error(PARSE("hash", "--"), "no files given", NULL);
    check_usage_error(PARSE("hash", "one", "-a"), "missing value for option", "-a");
    check_usage_error(PARSE("hash", "one", "--algorithm"), "missing value for option",
                      "--algorithm");
    check_usage_error(PARSE("hash", "-a", "md5", "one"), "unknown algorithm", "md5");
    check_usage_error(PARSE("hash", "--algorithm=", "one"), "unknown algorithm", "");
    check_usage_error(PARSE("hash", "--algorithms", "one"), "unknown option", "--algorithms");
    check_usage_error(PARSE("hash", "--follow-symlinks=yes", "one"), "unknown option",
                      "--follow-symlinks=yes");
    check_usage_error(PARSE("hash", "-rf"), "unknown option", "-rf");
}

int main(void) {
    test_commands();
    test_hash();
    test_hash_traversal_options();
    test_max_depth();
    test_baseline_commands();
    test_signing_commands();
    test_hash_errors();
    fim_args_free(&args);
    return TEST_RESULT();
}
