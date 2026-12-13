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
    test_hash_errors();
    fim_args_free(&args);
    return TEST_RESULT();
}
