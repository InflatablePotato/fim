/* SPDX-License-Identifier: Apache-2.0 */
/* The baseline format: the parser's rules one by one, and writing what was read. */
#include "baseline/baseline.h"
#include "core/clock.h"
#include "crypto/base64.h"
#include "crypto/random.h"
#include "test.h"

#include <stdlib.h>

#define HEX64 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

static const char linux_text[] =
    "{\"format\":\"fim-baseline\",\"version\":1,\"fim_version\":\"0.3.0\","
    "\"id\":\"4f1c9a2e-7b3d-4e8a-9c21-5d6e7f8a9b0c\",\"created\":\"2026-12-12T21:00:00Z\","
    "\"host\":\"web-01\",\"platform\":\"linux\",\"root\":\"/etc\",\"algorithm\":\"sha256\","
    "\"options\":{\"exclude\":[\"*.log\"],\"exclude_files\":[\"b.fim\",\"b.fim.sig\"],\"exclude_"
    "icase\":false,\"follow_symlinks\":false,"
    "\"cross_mounts\":false,\"include_offline\":true,\"max_depth\":3,"
    "\"xattr_names\":[\"security.capability\",\"user.note\"]},"
    "\"scan_complete\":false,"
    "\"counts\":{\"types\":{\"regular\":4,\"directory\":1,\"symlink\":1,\"other\":1},"
    "\"status\":{\"ok\":4,\"error\":2,"
    "\"skipped\":{\"cloud_placeholder\":0,\"pseudo_filesystem\":1}}},"
    "\"files\":["
    "{\"path\":\"a\",\"type\":\"directory\",\"status\":\"ok\",\"mode\":\"0755\",\"uid\":0,"
    "\"gid\":0},"
    "{\"path\":\"a-b\",\"type\":\"regular\",\"status\":\"ok\",\"size\":221,"
    "\"mtime_ns\":1797100000123456789,\"mode\":\"4644\",\"uid\":7,\"gid\":4294967295,\"nlink\":1,"
    "\"hash\":\"sha256:" HEX64 "\"},"
    "{\"path\":\"a/c\",\"type\":\"unknown\",\"status\":\"error\",\"error\":\"EACCES\"},"
    "{\"path\":\"a/d\",\"type\":\"regular\",\"status\":\"error\",\"error\":\"EACCES\","
    "\"size\":9,\"mtime_ns\":2,\"mode\":\"0600\",\"uid\":3,\"gid\":4,\"nlink\":1},"
    "{\"path\":\"link\",\"type\":\"symlink\",\"status\":\"ok\",\"mtime_ns\":-5,"
    "\"link_target_b64\":\"/w==\"},"
    "{\"path_b64\":\"cmVwb3J0/w==\",\"path_display\":\"report\xEF\xBF\xBD\",\"type\":\"regular\","
    "\"status\":\"ok\",\"hash\":\"sha256:" HEX64 "\"},"
    "{\"path\":\"sysinfo\",\"type\":\"regular\",\"status\":\"skipped\","
    "\"reason\":\"pseudo_filesystem\",\"size\":0}"
    "]}";

static const char windows_text[] =
    "{\"format\":\"fim-baseline\",\"version\":1,\"fim_version\":\"0.3.0\","
    "\"id\":\"4f1c9a2e-7b3d-4e8a-9c21-5d6e7f8a9b0c\",\"created\":\"2026-12-12T21:00:00Z\","
    "\"host\":\"PC\",\"platform\":\"windows\",\"root\":\"C:\\\\Data\",\"algorithm\":\"sha256\","
    "\"options\":{\"exclude\":[],\"exclude_files\":[],\"exclude_icase\":true,\"follow_symlinks\":"
    "false,"
    "\"cross_mounts\":false,\"include_offline\":false,\"max_depth\":null,"
    "\"xattr_names\":[]},"
    "\"scan_complete\":true,"
    "\"counts\":{\"types\":{\"regular\":2,\"directory\":0,\"symlink\":0,\"other\":0},"
    "\"status\":{\"ok\":1,\"error\":0,"
    "\"skipped\":{\"cloud_placeholder\":1,\"pseudo_filesystem\":0}}},"
    "\"files\":["
    "{\"path\":\"Cloud\",\"type\":\"regular\",\"status\":\"skipped\","
    "\"reason\":\"cloud_placeholder\"},"
    "{\"path_b64\":\"YQAA2A==\",\"path_display\":\"a\xEF\xBF\xBD\",\"type\":\"regular\","
    "\"status\":\"ok\",\"owner_sid\":\"S-1-5-18\",\"win_attrs\":[\"readonly\",\"system\"],"
    "\"hash\":\"sha256:" HEX64 "\"}"
    "]}";

static fim_status parse(const char *text, fim_baseline *baseline, fim_baseline_error *error) {
    return fim_baseline_parse(text, strlen(text), baseline, error);
}

/* Returns a copy of text with its first occurrence of from replaced. */
static char *replace(const char *text, const char *from, const char *to) {
    const char *at = strstr(text, from);
    CHECK(at != NULL);
    if (at == NULL) {
        (void)fprintf(stderr, "not found: %s\n", from);
        exit(1);
    }
    size_t before = (size_t)(at - text);
    size_t size = strlen(text) - strlen(from) + strlen(to) + 1;
    char *result = malloc(size);
    if (result == NULL) {
        exit(1);
    }
    (void)snprintf(result, size, "%.*s%s%s", (int)before, text, to, at + strlen(from));
    return result;
}

/* message may be NULL, if the changed text must be accepted. */
static void check(const char *text, const char *from, const char *to, const char *message,
                  size_t entry) {
    char *changed = replace(text, from, to);
    fim_baseline baseline;
    fim_baseline_error error;
    fim_status status = parse(changed, &baseline, &error);
    if (status != (message == NULL ? FIM_OK : FIM_ERR_BASELINE)) {
        (void)fprintf(stderr, "wrong result for %s -> %s (%s)\n", from, to,
                      error.message == NULL ? "accepted" : error.message);
        test_failures++;
    } else if (message != NULL) {
        CHECK_STR(error.message, message);
        CHECK(error.entry == entry);
        CHECK(baseline.entries == NULL && baseline.root == NULL);
    }
    if (status == FIM_OK) {
        fim_baseline_free(&baseline);
    }
    free(changed);
}

static void refuse(const char *from, const char *to, const char *message, size_t entry) {
    check(linux_text, from, to, message, entry);
}

static void refuse_windows(const char *from, const char *to, const char *message, size_t entry) {
    check(windows_text, from, to, message, entry);
}

static void test_fields(void) {
    fim_baseline b;
    fim_baseline_error error;
    CHECK(parse(linux_text, &b, &error) == FIM_OK);
    if (b.entry_count != 7) {
        CHECK(b.entry_count == 7);
        fim_baseline_free(&b);
        return;
    }
    CHECK_STR(b.id, "4f1c9a2e-7b3d-4e8a-9c21-5d6e7f8a9b0c");
    CHECK_STR(b.created, "2026-12-12T21:00:00Z");
    CHECK_STR(b.root, "/etc");
    CHECK(b.platform == FIM_PLATFORM_LINUX && b.algorithm == FIM_ALG_SHA256);
    CHECK(b.options.exclude_count == 1 && b.options.max_depth == 3 && b.options.include_offline);
    CHECK(!b.options.exclude_icase && !b.options.follow_symlinks && !b.options.cross_mounts);
    CHECK(b.counts.errors == 2 && b.counts.skipped[FIM_SKIP_PSEUDO_FS] == 1);
    CHECK(b.counts.ok == 4 && b.counts.hashed == 2);
    CHECK(b.counts.types[FIM_COUNT_REGULAR] == 4 && b.counts.types[FIM_COUNT_OTHER] == 1);
    CHECK(b.options.exclude_file_count == 2);
    CHECK_STR(b.options.exclude_files[1], "b.fim.sig");

    const fim_entry *file = &b.entries[1];
    CHECK_STR(file->path, "a-b");
    CHECK(file->has_size && file->size == 221);
    CHECK(file->has_mtime && file->mtime_ns == 1797100000123456789);
    CHECK(file->has_mode && file->mode == 04644 && file->uid == 7 && file->gid == UINT32_MAX);
    CHECK(file->has_nlink && file->nlink == 1 && !file->has_win_attrs && file->owner_sid == NULL);
    CHECK_STR(file->hash, "sha256:" HEX64);
    CHECK(b.entries[2].status == FIM_ENTRY_ERROR && b.entries[2].error == FIM_ERR_PERMISSION);
    CHECK(!b.entries[2].has_size && !b.entries[2].has_mode);
    const fim_entry *denied = &b.entries[3];
    CHECK(denied->status == FIM_ENTRY_ERROR && denied->has_size && denied->size == 9);
    CHECK(denied->mode == 0600 && denied->uid == 3 && denied->gid == 4 && denied->nlink == 1);
    CHECK(b.entries[4].mtime_ns == -5);
    CHECK_STR(b.entries[4].link_target, "\xFF");
    CHECK_STR(b.entries[5].path, "report\xFF");
    CHECK(b.entries[6].status == FIM_ENTRY_SKIPPED && b.entries[6].reason == FIM_SKIP_PSEUDO_FS);
    fim_baseline_free(&b);

    CHECK(parse(windows_text, &b, &error) == FIM_OK);
    if (b.entry_count == 2) {
        CHECK_STR(b.entries[1].path, "a\xED\xA0\x80");
    }
    CHECK(b.entry_count == 2);
    CHECK(b.options.max_depth == 0 && b.options.exclude_count == 0 && b.options.exclude_icase);
    fim_baseline_free(&b);
}

static void test_document(void) {
    fim_baseline b;
    fim_baseline_error error;
    CHECK(parse("", &b, &error) == FIM_ERR_BASELINE);
    CHECK(parse("[]", &b, &error) == FIM_ERR_BASELINE);
    CHECK(parse("{}", &b, &error) == FIM_ERR_BASELINE);
    CHECK_STR(error.message, "not a FIM baseline");
    for (size_t size = 0; size < sizeof linux_text - 1; size++) {
        if (fim_baseline_parse(linux_text, size, &b, &error) != FIM_ERR_BASELINE) {
            (void)fprintf(stderr, "accepted after truncation to %zu bytes\n", size);
            test_failures++;
            return;
        }
    }
    const char *json = "not valid JSON, or incomplete";
    refuse("]}", "]}x", json, 0);
    refuse("]}", "],}", json, 0);
    refuse("web-01", "\xFF", json, 0);
    refuse("{\"format", "/**/{\"format", json, 0);
    refuse("{\"format", "\xEF\xBB\xBF{\"format", json, 0);
    refuse("[\"*.log\"]", "[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]", json, 0);
}

static void test_header(void) {
    refuse("fim-baseline", "other", "not a FIM baseline", 0);
    refuse("\"version\":1", "\"version\":2", "unsupported format version", 0);
    refuse("\"version\":1", "\"version\":1.0", "unsupported format version", 0);
    refuse("\"host\"", "\"new\":1,\"host\"", "unknown field", 0);
    refuse("\"host\"", "\"id\":1,\"host\"", "duplicate field", 0);
    refuse("\"host\":\"web-01\",", "", "invalid or missing \"fim_version\" or \"host\"", 0);
    refuse("web-01", "a\\u0000b", "invalid or missing \"fim_version\" or \"host\"", 0);
    refuse("4f1c9a2e", "4F1C9A2E", "invalid or missing \"id\"", 0);
    refuse("5d6e7f8a9b0c", "5d6e7f8a9b0c0", "invalid or missing \"id\"", 0);
    refuse("21:00:00Z", "21:00:00", "invalid or missing \"created\"", 0);
    refuse("2026-12-12", "2026-13-12", "invalid or missing \"created\"", 0);
    refuse("\"linux\"", "\"beos\"", "unknown or missing \"platform\"", 0);
    refuse("/etc", "etc", "\"root\" is missing or not an absolute path", 0);
    refuse_windows("C:\\\\Data", "\\\\Data", "\"root\" is missing or not an absolute path", 0);
    check(windows_text, "C:\\\\Data", "\\\\\\\\server\\\\share", NULL, 0);
    refuse("\"algorithm\":\"sha256\"", "\"algorithm\":\"md5\"",
           "missing or unsupported \"algorithm\"", 0);
    refuse("\"algorithm\":\"sha256\"", "\"algorithm\":\"sha512\"",
           "invalid hash, or one that does not belong here", 2);

    const char *option = "an option is missing or not true or false";
    refuse("\"exclude_icase\":false,", "", option, 0);
    refuse("\"follow_symlinks\":false", "\"follow_symlinks\":0", option, 0);
    refuse("\"cross_mounts\":false,", "", option, 0);
    refuse("\"include_offline\":true,", "", option, 0);
    refuse(",\"max_depth\":3", "", "invalid \"max_depth\"", 0);
    refuse("\"max_depth\":3", "\"max_depth\":0", "invalid \"max_depth\"", 0);
    refuse("\"max_depth\":3", "\"max_depth\":4294967296", "invalid \"max_depth\"", 0);
    refuse("\"max_depth\":3", "\"max_depth\":1", "the path is deeper than \"max_depth\"", 3);
    check(linux_text, "\"max_depth\":3", "\"max_depth\":2", NULL, 0);
    refuse("[\"*.log\"]", "null", "\"exclude\" must be a list", 0);
    refuse("*.log", "!a", "invalid exclusion pattern", 0);
    refuse("\"*.log\"", "1", "invalid exclusion pattern", 0);

    const char *files = "invalid path in \"exclude_files\"";
    refuse("\"exclude_files\":[\"b.fim\",\"b.fim.sig\"],", "", "\"exclude_files\" must be a list",
           0);
    refuse("\"b.fim\"", "\"/b.fim\"", files, 0);
    refuse("\"b.fim\"", "\"../b.fim\"", files, 0);
    refuse("\"b.fim\"", "\"b\\u0000\"", files, 0);
    refuse("\"b.fim\"", "1", files, 0);
    check(windows_text, "\"exclude_files\":[]", "\"exclude_files\":[\"a\\\\b\"]", files, 0);

    static const char *const wrong[][2] = {
        {"\"regular\":4", "\"regular\":5"},
        {"\"directory\":1", "\"directory\":0"},
        {"\"symlink\":1", "\"symlink\":18446744073709551615"},
        {"\"other\":1", "\"other\":0"},
        {"\"regular\":4,\"directory\":1", "\"regular\":3,\"directory\":2"}, /* the same sum */
        {"\"ok\":4", "\"ok\":5"},
        {"\"error\":2", "\"error\":1"},
        {"\"ok\":4,\"error\":2", "\"ok\":5,\"error\":1"},
        {"\"pseudo_filesystem\":1", "\"pseudo_filesystem\":0"},
        {"\"cloud_placeholder\":0,\"pseudo_filesystem\":1",
         "\"cloud_placeholder\":1,\"pseudo_filesystem\":0"},
    };
    for (size_t i = 0; i < sizeof wrong / sizeof wrong[0]; i++) {
        refuse(wrong[i][0], wrong[i][1], "\"counts\" does not match the entries", 0);
    }
    refuse("\"error\":2,", "", "a count is missing or not a number", 0);
    refuse("\"ok\":4", "\"ok\":-4", "a count is missing or not a number", 0);
    refuse(",\"other\":1", "", "a count is missing or not a number", 0);
    refuse("\"other\":1", "\"other\":1,\"fifo\":0", "unknown field", 0);
    refuse("\"cloud_placeholder\":0,", "", "a count is missing or not a number", 0);
    refuse("\"cloud_placeholder\":0", "\"other\":0", "unknown field", 0);
    refuse("\"scan_complete\":false", "\"scan_complete\":true",
           "\"scan_complete\" does not match the entries", 0);
}

static void test_paths(void) {
    static const char *const invalid[] = {"",    "/a",   "../a", "a/..",     "a/../b",
                                          "./a", "a//b", "a/",   "a\\u0000b"};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        char text[64];
        (void)snprintf(text, sizeof text, "\"path\":\"%s\"", invalid[i]);
        refuse("\"path\":\"a\"", text, "invalid path", 1);
    }
    refuse("\"path\":\"a\",", "", "invalid path", 1);
    refuse("\"path\":\"a\"", "\"path\":\"a\",\"path_b64\":\"/w==\"", "invalid path", 1);
    refuse("\"path\":\"a\"", "\"path\":\"a\",\"path_display\":\"a\"", "invalid path", 1);
    refuse("cmVwb3J0/w==", "cmVwb3J0/x==", "invalid path", 6); /* stray bits */
    refuse("cmVwb3J0/w==", "cmVwb3J0/w", "invalid path", 6);
    refuse("cmVwb3J0/w==", "cmVwb3J0", "invalid path", 6); /* plain text */
    refuse("cmVwb3J0/w==", "Li4v/w==", "invalid path", 6); /* "../\xFF" */
    refuse("cmVwb3J0/w==", "AP8=", "invalid path", 6);     /* a NUL */
    refuse("report\xEF\xBF\xBD", "innocent", "invalid path", 6);
    refuse_windows("\"path\":\"Cloud\"", "\"path\":\"C:x\"", "invalid path", 1);
    refuse_windows("\"path\":\"Cloud\"", "\"path\":\"a\\\\b\"", "invalid path", 1);
    refuse_windows("YQAA2A==", "YQAA", "invalid path", 2); /* an odd number of bytes */

    refuse("\"a-b\"", "\"a\"", "duplicate path, or entries out of order", 2);
    refuse("\"a-b\"", "\"a/d\"", "duplicate path, or entries out of order", 3);
}

static void test_entries(void) {
    refuse("\"directory\",\"status\"", "\"folder\",\"status\"", "unknown or missing \"type\"", 1);
    refuse("\"directory\",\"status\"", "\"unknown\",\"status\"",
           "only an error can have the type \"unknown\"", 1);
    refuse("\"status\":\"ok\",\"mode\"", "\"status\":\"fine\",\"mode\"",
           "unknown or missing \"status\"", 1);
    refuse("\"status\":\"ok\",\"mode\"", "\"mode\"", "unknown or missing \"status\"", 1);
    refuse("\"status\":\"ok\"", "\"status\":\"ok\",\"error\":\"EIO\"",
           "an entry with status \"ok\" has an error or a reason", 1);
    refuse("\"status\":\"ok\"", "\"status\":\"ok\",\"acl\":{}", "unknown field", 1);

    refuse("\"EACCES\"", "\"EWHAT\"", "unknown or missing \"error\"", 3);
    refuse("\"EACCES\"", "\"EACCES\",\"size\":1", "an entry of type \"unknown\" has metadata", 3);
    const char *field = "an error has fields that it cannot have";
    refuse("\"size\":9", "\"size\":9,\"hash\":\"sha256:" HEX64 "\"", field, 4);
    refuse("\"size\":9", "\"size\":9,\"link_target\":\"a\"", field, 4);
    refuse("\"size\":9", "\"size\":9,\"streams\":[]", field, 4);
    refuse("\"size\":9", "\"size\":9,\"reason\":\"pseudo_filesystem\"", field, 4);
    refuse("\"size\":9", "\"size\":\"9\"", "invalid \"size\"", 4);
    check(linux_text, "\"size\":9,", "", NULL, 0);
    refuse("\"reason\":\"pseudo_filesystem\"", "\"reason\":\"tired\"",
           "unknown or missing \"reason\"", 7);
    refuse(",\"reason\":\"pseudo_filesystem\"", "", "unknown or missing \"reason\"", 7);
    refuse("\"size\":0", "\"hash\":\"sha256:" HEX64 "\"", "a skipped entry has a hash", 7);
    refuse("\"size\":0", "\"nlink\":1", "a skipped entry has fields that it cannot have", 7);
    check(linux_text, "\"size\":0", "\"size\":0,\"mtime_ns\":1", NULL, 0);

    refuse("\"size\":221", "\"size\":-1", "invalid \"size\"", 2);
    refuse("1797100000123456789", "9223372036854775808", "invalid \"mtime_ns\"", 2);
    refuse("1797100000123456789", "1.5", "invalid \"mtime_ns\"", 2);
    refuse("\"nlink\":1", "\"nlink\":\"1\"", "invalid \"nlink\"", 2);
    const char *mode = "invalid \"mode\", \"uid\" or \"gid\"";
    refuse("\"0755\"", "\"755\"", mode, 1);
    refuse("\"0755\"", "\"0789\"", mode, 1);
    refuse("\"mode\":\"0755\",", "", mode, 1);
    refuse("4294967295", "4294967296", mode, 2);
    refuse("\"size\":221", "\"win_attrs\":[]", "invalid \"win_attrs\"", 2);
    refuse("\"size\":221", "\"owner_sid\":\"S-1-5-18\"", "invalid \"owner_sid\"", 2);
    refuse_windows("S-1-5-18", "root", "invalid \"owner_sid\"", 2);
    refuse_windows("[\"readonly\",\"system\"]", "[\"system\",\"readonly\"]",
                   "invalid \"win_attrs\"", 2);
    refuse_windows("[\"readonly\",\"system\"]", "[\"system\",\"system\"]", "invalid \"win_attrs\"",
                   2);
    refuse("\"link_target_b64\":\"/w==\"", "\"link_target\":\"\"", "invalid link target", 5);

    const char *hash = "invalid hash, or one that does not belong here";
    refuse(",\"hash\":\"sha256:" HEX64 "\"", "", "a file has no hash", 2);
    refuse("sha256:e3", "sha256:E3", hash, 2);
    refuse("sha256:e3", "sha256:3", hash, 2);
    refuse("sha256:e3", "sha512:e3", hash, 2);
    refuse("\"link_target_b64\":\"/w==\"", "\"hash\":\"sha256:" HEX64 "\"", hash, 5);
}

static void test_xattr(void) {
#define XATTR(value) "\"status\":\"ok\",\"xattr\":" value ",\"mode\""
    const char *from = "\"status\":\"ok\",\"mode\"";
    check(linux_text, from, XATTR("{}"), NULL, 0);
    check(linux_text, from, XATTR("{\"user.note\":\"\"}"), NULL, 0); /* set, but empty */
    check(linux_text, from, XATTR("{\"security.capability\":\"/w==\",\"user.note\":\"AA==\"}"),
          NULL, 0);
    const char *mismatch = "\"xattr\" does not match \"xattr_names\"";
    refuse(from, XATTR("{\"user.other\":\"AA==\"}"), mismatch, 1);
    refuse(from, XATTR("{\"\":\"AA==\"}"), mismatch, 1);
    refuse(from, XATTR("{\"user.note\\u0000\":\"AA==\"}"), mismatch, 1);
    refuse(from, XATTR("{\"user.note\":\"AA==\",\"user.note\":\"AA==\"}"), mismatch, 1);
    refuse(from, XATTR("{\"user.note\":\"AA==\",\"security.capability\":\"AA==\"}"), mismatch, 1);
    refuse(from, XATTR("[]"), "\"xattr\" must be an object", 1);
    const char *value = "invalid value in \"xattr\"";
    refuse(from, XATTR("{\"user.note\":1}"), value, 1);
    refuse(from, XATTR("{\"user.note\":\"AA\"}"), value, 1);
    refuse(from, XATTR("{\"user.note\":\"AB==\"}"), value, 1); /* stray bits */
    refuse(from, XATTR("{\"user.note\":\"AA==\\u0000\"}"), value, 1);
    refuse("\"size\":9", "\"size\":9,\"xattr\":{}", "an error has fields that it cannot have", 4);
    refuse("\"size\":0", "\"xattr\":{}", "a skipped entry has fields that it cannot have", 7);
    refuse_windows("\"owner_sid\"", "\"xattr\":{},\"owner_sid\"",
                   "\"xattr\" without \"xattr_names\"", 2);

    const char *name = "invalid name in \"xattr_names\", or names out of order";
    const char *list = "\"security.capability\",\"user.note\"";
    refuse(list, "\"\"", name, 0);
    refuse(list, "1", name, 0);
    refuse(list, "\"a\\u0000b\"", name, 0);
    refuse(list, "\"b\",\"a\"", name, 0);
    refuse(list, "\"a\",\"a\"", name, 0);
    refuse(",\"xattr_names\":[\"security.capability\",\"user.note\"]", "",
           "\"xattr_names\" must be a list", 0);
    char text[FIM_XATTR_NAME_MAX + 4];
    memset(text, 'x', sizeof text);
    text[0] = text[FIM_XATTR_NAME_MAX + 1] = '"';
    text[FIM_XATTR_NAME_MAX + 2] = '\0';
    check(linux_text, list, text, NULL, 0);
    text[FIM_XATTR_NAME_MAX + 1] = 'x';
    text[FIM_XATTR_NAME_MAX + 2] = '"';
    text[FIM_XATTR_NAME_MAX + 3] = '\0';
    refuse(list, text, name, 0);

    char *changed = replace(linux_text, from, XATTR("{\"user.note\":\"AA==\"}"));
    fim_baseline baseline;
    fim_baseline_error error;
    CHECK(parse(changed, &baseline, &error) == FIM_OK);
    CHECK(baseline.options.xattr_name_count == 2 && baseline.entries[0].xattr_count == 1);
    CHECK(baseline.entries[0].has_xattrs && !baseline.entries[1].has_xattrs);
    char *written;
    size_t size;
    CHECK(fim_baseline_write(&baseline, &written, &size) == FIM_OK);
    CHECK(strstr(written, "\"user.note\": \"AA==\"") != NULL);
    free(written);
    fim_baseline_free(&baseline);
    free(changed);
}

/* What is written must be read back as the same thing, so writing it again gives the same text. */
static void check_round_trip(const char *text) {
    fim_baseline baseline;
    fim_baseline_error error;
    char *first = NULL;
    char *second = NULL;
    size_t first_size = 0;
    size_t second_size = 0;
    CHECK(parse(text, &baseline, &error) == FIM_OK);
    size_t count = baseline.entry_count;
    CHECK(fim_baseline_write(&baseline, &first, &first_size) == FIM_OK);
    fim_baseline_free(&baseline);
    CHECK(fim_baseline_parse(first, first_size, &baseline, &error) == FIM_OK);
    CHECK(baseline.entry_count == count);
    CHECK(fim_baseline_write(&baseline, &second, &second_size) == FIM_OK);
    fim_baseline_free(&baseline);
    CHECK(first_size == second_size && first != NULL && second != NULL &&
          memcmp(first, second, first_size) == 0);
    free(first);
    free(second);
}

static void test_streams(void) {
#define STREAMS(list) "\"streams\":[" list "],\"owner_sid\""
#define STREAM(name) "{" name ",\"size\":26,\"hash\":\"sha256:" HEX64 "\"}"
    const char *from = "\"owner_sid\"";
    check(windows_text, from, STREAMS(""), NULL, 0);
    check(windows_text, from,
          STREAMS(STREAM("\"name\":\"Zone.Identifier\"") "," STREAM("\"name\":\"a\"") "," STREAM(
              "\"name_b64\":\"YgAA2A==\"")),
          NULL, 0);
    const char *name = "invalid or missing \"name\" of a stream";
    refuse_windows(from, STREAMS(STREAM("\"name\":\"\"")), name, 2);
    refuse_windows(from, STREAMS(STREAM("\"name\":\"a:$DATA\"")), name, 2);
    refuse_windows(from, STREAMS(STREAM("\"name\":\"a/b\"")), name, 2);
    refuse_windows(from, STREAMS(STREAM("\"name\":\"a\",\"name_b64\":\"YgAA2A==\"")), name, 2);
    const char *order = "duplicate stream, or streams out of order";
    refuse_windows(from, STREAMS(STREAM("\"name\":\"a\"") "," STREAM("\"name\":\"a\"")), order, 2);
    refuse_windows(from, STREAMS(STREAM("\"name\":\"b\"") "," STREAM("\"name\":\"a\"")), order, 2);
    refuse_windows(from, STREAMS(STREAM("\"name\":\"a\",\"date\":1")), "unknown field", 2);
    const char *content = "invalid or missing \"size\" or \"hash\" of a stream";
    refuse_windows(from, STREAMS("{\"name\":\"a\",\"size\":1}"), content, 2);
    refuse_windows(from, STREAMS("{\"name\":\"a\",\"hash\":\"sha256:" HEX64 "\"}"), content, 2);
    refuse_windows(from, STREAMS("{\"name\":\"a\",\"size\":1,\"hash\":\"sha512:" HEX64 "\"}"),
                   content, 2);
    const char *place = "invalid \"streams\", or one that does not belong here";
    refuse("\"status\":\"ok\"", "\"status\":\"ok\",\"streams\":[]", place, 1);
    refuse_windows(from, "\"streams\":{},\"owner_sid\"", place, 2);
    refuse_windows("\"reason\":\"cloud_placeholder\"",
                   "\"reason\":\"cloud_placeholder\",\"streams\":[]",
                   "a skipped entry has fields that it cannot have", 1);

    char *text = replace(windows_text, from, STREAMS(""));
    fim_baseline baseline;
    fim_baseline_error error;
    CHECK(parse(text, &baseline, &error) == FIM_OK);
    size_t last = baseline.entry_count - 1;
    CHECK(baseline.entries[last].has_streams && baseline.entries[last].stream_count == 0);
    fim_baseline_free(&baseline);
    check_round_trip(text);
    free(text);

    text = replace(windows_text, from,
                   STREAMS(STREAM("\"name\":\"a;b\"") "," STREAM("\"name_b64\":\"YgAA2A==\"")));
    CHECK(parse(text, &baseline, &error) == FIM_OK);
    const fim_entry *entry = &baseline.entries[last];
    CHECK(entry->stream_count == 2 && entry->streams[0].size == 26);
    CHECK_STR(entry->streams[0].name, "a;b");
    CHECK_STR(entry->streams[1].name, "b\xED\xA0\x80");
    fim_entry copy;
    CHECK(fim_entry_copy(entry, &copy) == FIM_OK);
    CHECK(copy.has_streams && copy.stream_count == 2);
    CHECK_STR(copy.streams[1].name, entry->streams[1].name);
    CHECK_STR(copy.streams[1].hash, entry->streams[1].hash);
    fim_entry_free(&copy);
    fim_baseline_free(&baseline);
    check_round_trip(text);
    free(text);
}

static void test_helpers(void) {
    char time[FIM_TIME_TEXT_SIZE];
    CHECK(fim_time_format(0, time));
    CHECK_STR(time, "1970-01-01T00:00:00Z");
    CHECK(fim_time_format(951782399, time));
    CHECK_STR(time, "2000-02-28T23:59:59Z");
    CHECK(fim_time_format(951782400, time));
    CHECK_STR(time, "2000-02-29T00:00:00Z");
    CHECK(fim_time_format(1797109200, time));
    CHECK_STR(time, "2026-12-12T21:00:00Z");
    CHECK(fim_time_format(4107542400, time));
    CHECK_STR(time, "2100-03-01T00:00:00Z");
    CHECK(fim_time_format(253402300799, time));
    CHECK_STR(time, "9999-12-31T23:59:59Z");
    CHECK(!fim_time_format(-1, time) && !fim_time_format(253402300800, time));
    CHECK(fim_clock_now() > 1700000000);

    char first[FIM_UUID_TEXT_SIZE];
    char second[FIM_UUID_TEXT_SIZE];
    CHECK(fim_random_uuid(first) == FIM_OK && fim_random_uuid(second) == FIM_OK);
    CHECK(strlen(first) == 36 && first[14] == '4' && strchr("89ab", first[19]) != NULL);
    CHECK(strcmp(first, second) != 0);

    static const char *const invalid[] = {"A",    "====", " /w==",   "/w==\n",
                                          "/x==", "/w=a", "/w==/w=="};
    unsigned char *data;
    size_t size;
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        CHECK(fim_base64_decode(invalid[i], &data, &size) == FIM_ERR_USAGE);
    }
    CHECK(fim_base64_decode("AP8=", &data, &size) == FIM_OK && size == 2 && data[1] == 0xFF);
    free(data);
    CHECK(fim_base64_decode("", &data, &size) == FIM_OK && size == 0);
    free(data);
}

int main(void) {
    test_fields();
    test_document();
    test_header();
    test_paths();
    test_entries();
    test_xattr();
    test_streams();
    check_round_trip(linux_text);
    check_round_trip(windows_text);
    test_helpers();
    return TEST_RESULT();
}
