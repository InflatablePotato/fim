/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Every combination of what a baseline says and what a scan finds, spec section 7.3. The objects
 * are made up, so that this also covers on every platform what only one of them can have on disk.
 */
#include "baseline/compare.h"
#include "reporting/text.h"
#include "test.h"

#include <stdio.h>
#include <stdlib.h>

/* What a scan finds, and at the same time what a baseline entry contains. */
typedef struct {
    const char *path;
    fim_entry entry; /* without a path; the strings are constants */
    fim_walk_limit limit;
    fim_walk_exclusion excluded;
} object;

static char hash_a[] = "sha256:a";
static char hash_b[] = "sha256:b";

#define FILE_OK(hash_text)                                                                         \
    { .type = FIM_TYPE_REGULAR, .hash = (hash_text), .has_mtime = true, .mtime_ns = 5 }
#define DIRECTORY                                                                                  \
    { .type = FIM_TYPE_DIRECTORY, .has_mode = true, .mode = 0755 }
#define FAILED(kind, code)                                                                         \
    { .type = (kind), .status = FIM_ENTRY_ERROR, .error = (code) }
#define SKIPPED(why)                                                                               \
    { .type = FIM_TYPE_REGULAR, .status = FIM_ENTRY_SKIPPED, .reason = (why) }

static char output[4096];
static char similar[1024];
static bool content_was_read;
static fim_platform baseline_platform;
static fim_platform scanned_platform;
static const char *patterns[4];
static size_t pattern_count;
static const char *baseline_names[4]; /* attributes that each side collected */
static size_t baseline_name_count;
static const char *scan_names[4];
static size_t scan_name_count;
static uint64_t pattern_hits[4];
static fim_compare_totals totals;

/* Writes the findings to output, with the text that users see. */
static void describe(const fim_findings *findings) {
    static const char *const names[FIM_RESULT_COUNT] = {"OK",  "MOD", "META", "REN", "NEW",
                                                        "DEL", "CHG", "ERR",  "SKIP"};
    fim_buffer text = {0};
    for (size_t i = 0; i < findings->count; i++) {
        const fim_finding *finding = &findings->items[i];
        fim_buffer detail = {0};
        fim_text_detail(&detail, finding);
        fim_buffer_format(&text, "%s ", names[finding->result]);
        if (finding->old_path != NULL) {
            fim_buffer_format(&text, "%s -> ", finding->old_path);
        }
        fim_buffer_format(&text, "%s%s%s\n", finding->path, detail.size > 0 ? ": " : "",
                          detail.size > 0 ? detail.data : "");
        fim_buffer_free(&detail);
    }
    CHECK(text.status == FIM_OK && text.size < sizeof output);
    (void)snprintf(output, sizeof output, "%s", text.size > 0 ? text.data : "");
    fim_buffer_free(&text);
}

static char *copy(const char *text) {
    char *result = NULL;
    if (text != NULL && fim_copy_text(text, &result) != FIM_OK) {
        exit(1);
    }
    return result;
}

static fim_entry copy_entry(const object *from) {
    fim_entry entry = from->entry;
    entry.path = copy(from->path);
    entry.hash = copy(from->entry.hash);
    entry.link_target = copy(from->entry.link_target);
    entry.owner_sid = copy(from->entry.owner_sid);
    entry.xattrs = NULL;
    if (entry.xattr_count > 0) {
        entry.xattrs = calloc(entry.xattr_count, sizeof *entry.xattrs);
        if (entry.xattrs == NULL) {
            exit(1);
        }
    }
    for (size_t i = 0; i < entry.xattr_count; i++) {
        entry.xattrs[i].name = copy(from->entry.xattrs[i].name);
        entry.xattrs[i].value = copy(from->entry.xattrs[i].value);
    }
    entry.streams = NULL;
    if (entry.stream_count > 0) {
        entry.streams = calloc(entry.stream_count, sizeof *entry.streams);
        if (entry.streams == NULL) {
            exit(1);
        }
    }
    for (size_t i = 0; i < entry.stream_count; i++) {
        entry.streams[i].name = copy(from->entry.streams[i].name);
        entry.streams[i].size = from->entry.streams[i].size;
        entry.streams[i].hash = copy(from->entry.streams[i].hash);
    }
    return entry;
}

static fim_status record(void *context, bool read_content, fim_entry *entry) {
    content_was_read = read_content;
    *entry = copy_entry(context);
    if (!read_content) {
        free(entry->hash);
        entry->hash = NULL;
        fim_entry_free_streams(entry);
    }
    return FIM_OK;
}

static void compare(const object *old, size_t old_count, object *now, size_t now_count) {
    fim_baseline baseline = {.platform = baseline_platform};
    if (baseline_name_count > 0) {
        baseline.options.xattr_names = calloc(baseline_name_count, sizeof(char *));
        if (baseline.options.xattr_names == NULL) {
            exit(1);
        }
    }
    for (size_t i = 0; i < baseline_name_count; i++) {
        baseline.options.xattr_names[baseline.options.xattr_name_count++] = copy(baseline_names[i]);
    }
    for (size_t i = 0; i < old_count; i++) {
        fim_entry entry = copy_entry(&old[i]);
        CHECK(fim_baseline_append(&baseline, &entry) == FIM_OK);
    }
    content_was_read = false;
    fim_compare_options options = {.baseline = &baseline,
                                   .platform = scanned_platform,
                                   .xattr_names = scan_names,
                                   .xattr_name_count = scan_name_count,
                                   .patterns = patterns,
                                   .pattern_count = pattern_count};
    fim_comparison *comparison;
    CHECK(fim_compare_new(&options, &comparison) == FIM_OK);
    for (size_t i = 0; i < now_count; i++) {
        fim_compare_object next = {.path = now[i].path,
                                   .type = now[i].entry.type,
                                   .excluded = now[i].excluded,
                                   .limit = now[i].limit,
                                   .has_size = now[i].entry.has_size,
                                   .size = now[i].entry.size,
                                   .record = record,
                                   .context = &now[i]};
        CHECK(fim_compare_next(comparison, &next) == FIM_OK);
    }
    CHECK(fim_compare_finish(comparison) == FIM_OK);
    totals = *fim_compare_get_totals(comparison);
    describe(fim_compare_findings(comparison));
    similar[0] = '\0';
    size_t similar_count;
    const fim_similar_pair *pairs = fim_compare_similar(comparison, &similar_count);
    for (size_t i = 0; i < similar_count; i++) {
        size_t length = strlen(similar);
        (void)snprintf(similar + length, sizeof similar - length, "%s~%s %d\n", pairs[i].old_path,
                       pairs[i].new_path, (int)pairs[i].similarity);
    }
    for (size_t i = 0; i < pattern_count; i++) {
        pattern_hits[i] = fim_compare_pattern_hits(comparison, i);
    }
    fim_compare_free(comparison);
    fim_baseline_free(&baseline);
}

static int exit_code(void) {
    return totals.incomplete ? 3 : totals.differences ? 1 : 0;
}

/* Compares one entry with one object. Either can be NULL. */
static void check(const fim_entry *old, const fim_entry *now, const char *expected, int code) {
    object before = {.path = "x"};
    object after = {.path = "x"};
    if (old != NULL) {
        before.entry = *old;
    }
    if (now != NULL) {
        after.entry = *now;
    }
    compare(&before, old != NULL, &after, now != NULL);
    CHECK_STR(output, expected);
    CHECK(exit_code() == code);
}

static void test_table(void) {
    const fim_entry a = FILE_OK(hash_a);
    const fim_entry b = FILE_OK(hash_b);
    const fim_entry directory = DIRECTORY;
    const fim_entry denied = FAILED(FIM_TYPE_REGULAR, FIM_ERR_PERMISSION);
    const fim_entry changing = FAILED(FIM_TYPE_REGULAR, FIM_ERR_CHANGED);
    const fim_entry in_use = FAILED(FIM_TYPE_REGULAR, FIM_ERR_MAY_HAVE_CHANGED);
    const fim_entry offline = SKIPPED(FIM_SKIP_PLACEHOLDER);
    const fim_entry pseudo = SKIPPED(FIM_SKIP_PSEUDO_FS);

    check(&a, &a, "", 0);
    CHECK(content_was_read && totals.results[FIM_RESULT_OK] == 1);
    check(&a, &b, "MOD x\n", 1);
    check(&a, &directory, "MOD x: type: regular -> directory\n", 1);
    check(&a, NULL, "DEL x\n", 1);
    check(&a, &denied, "ERR x: permission denied\n", 3);
    check(&a, &changing, "CHG x: changed while being hashed\n", 3);
    check(&a, &in_use, "CHG x: in use, may have changed\n", 3);
    check(&a, &offline, "SKIP x: cloud placeholder, not downloaded\n", 3);
    check(&a, &pseudo, "SKIP x: pseudo-filesystem\n", 3);

    const char *recorded = "SKIP x: error in the baseline: permission denied\n";
    check(&denied, &a, "NEW x: no baseline digest\n", 1);
    CHECK(content_was_read);
    check(&denied, &directory, "MOD x: type: regular -> directory\n", 1);
    check(&denied, &denied, recorded, 3);
    check(&denied, &changing, recorded, 3);
    check(&denied, &offline, recorded, 3);
    check(&denied, NULL, "DEL x: error in the baseline: permission denied\n", 3);
    CHECK(totals.differences);
    /* Listed, but gone when it was opened. A link that leads nowhere looks the same both times. */
    const fim_entry vanished = FAILED(FIM_TYPE_UNKNOWN, FIM_ERR_NOT_FOUND);
    check(&denied, &vanished, "ERR x: not found\n", 3);
    check(&vanished, &vanished, "SKIP x: error in the baseline: not found\n", 3);

    check(&offline, &a, "NEW x: no baseline digest\n", 1);
    CHECK(content_was_read);
    check(&offline, &offline, "SKIP x: cloud placeholder, not downloaded\n", 0);
    check(&pseudo, &pseudo, "SKIP x: pseudo-filesystem\n", 0);
    check(&offline, &denied, "ERR x: permission denied\n", 3);
    check(&offline, &changing, "CHG x: changed while being hashed\n", 3);
    check(&offline, NULL, "DEL x\n", 1);
    check(&offline, &directory, "MOD x: type: regular -> directory\n", 1);

    check(NULL, &a, "NEW x\n", 1);
    CHECK(!content_was_read);
    check(NULL, &offline, "NEW x\n", 1);
    check(NULL, &denied, "ERR x: not in the baseline; permission denied\n", 3);
    check(NULL, &changing, "CHG x: not in the baseline; changed while being hashed\n", 3);
}

/* An entry that was an error has metadata, but nothing is known about its content. */
static void test_error_metadata(void) {
    const fim_entry old = {.type = FIM_TYPE_REGULAR,
                           .status = FIM_ENTRY_ERROR,
                           .error = FIM_ERR_PERMISSION,
                           .has_size = true,
                           .size = 5,
                           .has_mtime = true,
                           .has_mode = true,
                           .mode = 0600,
                           .has_nlink = true,
                           .nlink = 1};
    fim_entry now = old;
    check(&old, &now, "SKIP x: error in the baseline: permission denied\n", 3);
    now.uid = 1;
    check(&old, &now, "META x: uid; error in the baseline: permission denied\n", 3);
    CHECK(totals.differences);
    now.mode = 0644;
    now.size = 6;
    now.mtime_ns = 1;
    now.gid = 1;
    now.nlink = 2;
    check(&old, &now,
          "META x: size, mtime, nlink, mode, uid, gid; error in the baseline: permission denied\n",
          3);

    now.status = FIM_ENTRY_OK; /* it can be read now */
    now.hash = hash_a;
    check(&old, &now, "NEW x: no baseline digest; changed: size, mtime, nlink, mode, uid, gid\n",
          1);

    /* What is missing on one side could not be read there, so it is not a difference. */
    const fim_entry denied = FAILED(FIM_TYPE_REGULAR, FIM_ERR_PERMISSION);
    check(&old, &denied, "SKIP x: error in the baseline: permission denied\n", 3);
    check(&denied, &old, "SKIP x: error in the baseline: permission denied\n", 3);
    const fim_entry unknown = FAILED(FIM_TYPE_UNKNOWN, FIM_ERR_IO);
    check(&old, &unknown, "SKIP x: error in the baseline: permission denied\n", 3);
    const fim_entry directory = FAILED(FIM_TYPE_DIRECTORY, FIM_ERR_PERMISSION);
    check(&old, &directory, "MOD x: type: regular -> directory\n", 3);

    char system[] = "S-1-5-18";
    char user[] = "S-1-5-21-1";
    fim_entry windows = {.type = FIM_TYPE_REGULAR,
                         .status = FIM_ENTRY_ERROR,
                         .error = FIM_ERR_PERMISSION,
                         .owner_sid = system,
                         .has_win_attrs = true};
    fim_entry changed = windows;
    changed.owner_sid = user;
    changed.win_attrs = FIM_WIN_HIDDEN;
    check(&windows, &changed,
          "META x: owner_sid, win_attrs; error in the baseline: permission denied\n", 3);
    changed = windows;
    changed.owner_sid = NULL;
    check(&windows, &changed, "SKIP x: error in the baseline: permission denied\n", 3);

    /* A directory is still not changed by what is added to it. */
    fim_entry before = directory;
    before.has_size = before.has_mtime = before.has_nlink = before.has_mode = true;
    fim_entry after = before;
    after.size = 1;
    after.mtime_ns = 1;
    after.nlink = 1;
    check(&before, &after, "SKIP x: error in the baseline: permission denied\n", 3);
    after.mode = 0700;
    check(&before, &after, "META x: mode; error in the baseline: permission denied\n", 3);
}

static void test_streams(void) {
    char a[] = "a";
    char b[] = "b";
    char c[] = "c";
    fim_stream first[] = {{a, 1, hash_a}, {b, 2, hash_a}};
    fim_stream second[] = {{b, 2, hash_b}, {c, 3, hash_a}};
    fim_stream grown[] = {{a, 5, hash_b}, {b, 2, hash_a}};
    fim_entry old = FILE_OK(hash_a);
    old.has_streams = true;
    old.streams = first;
    old.stream_count = 2;
    fim_entry now = old;
    check(&old, &now, "", 0);
    now.streams = grown;
    check(&old, &now, "MOD x: stream changed: a, 1 -> 5 bytes\n", 1);
    now.streams = second;
    check(&old, &now,
          "MOD x: stream removed: a, 1 bytes; stream changed: b, 2 -> 2 bytes; "
          "stream added: c, 3 bytes\n",
          1);
    now.streams = first;
    now.stream_count = 1;
    now.hash = hash_b;
    now.mtime_ns = 9;
    check(&old, &now, "MOD x: content; stream removed: b, 2 bytes\n", 1);
    now.stream_count = 0;
    now.hash = hash_a;
    now.mtime_ns = old.mtime_ns;
    check(&old, &now, "MOD x: stream removed: a, 1 bytes; stream removed: b, 2 bytes\n", 1);
    check(&now, &old, "MOD x: stream added: a, 1 bytes; stream added: b, 2 bytes\n", 1);

    /* Nobody looked on the other side. That must not look like a success, or like a difference. */
    const fim_entry without = FILE_OK(hash_a);
    check(&old, &without, "", 3);
    CHECK(!totals.differences && totals.streams_not_compared == 1);
    check(&without, &old, "", 3);
    check(&now, &without, "", 3);
    const fim_entry changed = FILE_OK(hash_b);
    check(&old, &changed, "MOD x\n", 3);

    /* A directory is asked for its streams. */
    fim_entry directory = DIRECTORY;
    directory.has_streams = true;
    fim_entry hiding = directory;
    hiding.streams = first;
    hiding.stream_count = 1;
    check(&directory, &hiding, "MOD x: stream added: a, 1 bytes\n", 1);
    CHECK(content_was_read);

    /* Found by the main content, as for any rename. */
    object before = {.path = "old", .entry = old};
    object after = {.path = "new", .entry = now};
    before.entry.has_size = after.entry.has_size = true;
    before.entry.size = after.entry.size = 7;
    compare(&before, 1, &after, 1);
    CHECK_STR(output, "REN old -> new: stream removed: a, 1 bytes; stream removed: b, 2 bytes\n");
}

static void test_xattrs(void) {
    char a[] = "a";
    char b[] = "b";
    char first[] = "AA==";
    char second[] = "/w==";
    fim_xattr both[] = {{a, first}, {b, first}};
    fim_xattr changed[] = {{a, second}, {b, first}};
    fim_entry old = FILE_OK(hash_a);
    old.has_xattrs = true;
    old.xattrs = both;
    old.xattr_count = 2;
    fim_entry now = old;
    baseline_names[0] = scan_names[0] = a;
    baseline_names[1] = scan_names[1] = b;
    baseline_name_count = scan_name_count = 2;
    check(&old, &now, "", 0);
    now.xattrs = changed;
    check(&old, &now, "META x: a\n", 1);
    now.xattrs = both;
    now.xattr_count = 1;
    check(&old, &now, "META x: b\n", 1); /* removed */
    check(&now, &old, "META x: b\n", 1); /* added */
    now.xattr_count = 0;
    check(&old, &now, "META x: a, b\n", 1);
    now.has_xattrs = false; /* a filesystem without attributes */
    check(&old, &now, "META x: a, b\n", 1);
    check(&now, &now, "", 0);

    /* Only "a" is in both lists. The result is never complete, even without a difference. */
    scan_name_count = 1;
    now = old;
    now.xattr_count = 1;
    check(&old, &now, "", 3);
    CHECK(totals.xattr_names_differ && !totals.differences);
    now.xattrs = changed;
    check(&old, &now, "META x: a\n", 3);
    scan_names[0] = "c";
    check(&old, &now, "", 3);
    scan_name_count = 0;
    now.has_xattrs = false;
    now.xattr_count = 0;
    check(&old, &now, "", 3);
    baseline_name_count = 0;
    check(&now, &now, "", 0);
    CHECK(!totals.xattr_names_differ);
}

static void test_metadata(void) {
    const fim_entry old = {.type = FIM_TYPE_REGULAR,
                           .hash = hash_a,
                           .has_mtime = true,
                           .has_mode = true,
                           .mode = 0644,
                           .has_nlink = true,
                           .nlink = 1};
    fim_entry now = old;
    now.mode = 04644;
    check(&old, &now, "META x: mode\n", 1);
    now.mtime_ns = 1;
    now.uid = 1;
    now.gid = 1;
    now.nlink = 2;
    check(&old, &now, "META x: mtime, nlink, mode, uid, gid\n", 1);
    now = old;
    now.has_mode = false;
    now.has_mtime = false;
    check(&old, &now, "META x: mtime, mode\n", 1);
    now = old;
    char destination[] = "/elsewhere"; /* it is now a link that was followed */
    now.link_target = destination;
    check(&old, &now, "META x: link_target\n", 1);

    /* Another platform does not have all fields, which says nothing about the file. */
    char sid[] = "S-1-5-18";
    now = (fim_entry){.type = FIM_TYPE_REGULAR,
                      .hash = hash_a,
                      .has_mtime = true,
                      .has_nlink = true,
                      .nlink = 1,
                      .has_win_attrs = true,
                      .win_attrs = FIM_WIN_HIDDEN,
                      .owner_sid = sid};
    check(&old, &now, "META x: mode, owner_sid, win_attrs\n", 1);
    scanned_platform = FIM_PLATFORM_WINDOWS;
    check(&old, &now, "", 0);
    now.mtime_ns = 1;
    check(&old, &now, "META x: mtime\n", 1);
    scanned_platform = FIM_PLATFORM_LINUX;

    fim_entry directory = {.type = FIM_TYPE_DIRECTORY, .has_mtime = true, .has_nlink = true};
    fim_entry fuller = directory;
    fuller.mtime_ns = 9;
    fuller.nlink = 3;
    check(&directory, &fuller, "", 0);

    char first[] = "first";
    char second[] = "second";
    fim_entry link = {.type = FIM_TYPE_SYMLINK, .link_target = first};
    fim_entry moved = {.type = FIM_TYPE_SYMLINK, .link_target = second};
    check(&link, &link, "", 0);
    check(&link, &moved, "MOD x: link_target\n", 1);
}

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

/* "a-b" sorts between the directory "a" and what it contains. */
static void test_unseen_directories(void) {
    const object old[] = {{.path = "a", .entry = DIRECTORY},
                          {.path = "a-b", .entry = FILE_OK(hash_a)},
                          {.path = "a/c", .entry = DIRECTORY},
                          {.path = "a/c/d", .entry = FILE_OK(hash_a)},
                          {.path = "a/e", .entry = FAILED(FIM_TYPE_REGULAR, FIM_ERR_IO)},
                          {.path = "b", .entry = FILE_OK(hash_a)}};
    const char *below = "ERR a/c: inside a directory that was not checked\n"
                        "ERR a/c/d: inside a directory that was not checked\n"
                        "ERR a/e: inside a directory that was not checked\n"
                        "DEL b\n";
    char expected[512];

    object now[] = {{.path = "a", .entry = FAILED(FIM_TYPE_DIRECTORY, FIM_ERR_PERMISSION)}};
    compare(old, COUNT(old), now, 1);
    (void)snprintf(expected, sizeof expected, "ERR a: permission denied\nDEL a-b\n%s", below);
    CHECK_STR(output, expected);

    now[0] = (object){.path = "a", .entry = FAILED(FIM_TYPE_UNKNOWN, FIM_ERR_IO)};
    compare(old, COUNT(old), now, 1);
    (void)snprintf(expected, sizeof expected, "ERR a: I/O error\nDEL a-b\n%s", below);
    CHECK_STR(output, expected);

    now[0] = (object){.path = "a", .entry = DIRECTORY, .limit = FIM_NOT_ENTERED_MOUNT};
    compare(old, COUNT(old), now, 1);
    (void)snprintf(expected, sizeof expected, "DEL a-b\n%s", below);
    CHECK_STR(output, expected);
    CHECK(exit_code() == 3);

    /* Nothing can be inside a file, so this confirms that the contents are gone. */
    now[0] = (object){.path = "a", .entry = FILE_OK(hash_a)};
    compare(old, 4, now, 1);
    CHECK_STR(output, "MOD a: type: directory -> regular\nDEL a-b\nDEL a/c\nDEL a/c/d\n");
    CHECK(exit_code() == 1);
}

static void test_order(void) {
    const object old[] = {{.path = "a", .entry = DIRECTORY},
                          {.path = "a/c", .entry = FILE_OK(hash_a)},
                          {.path = "d", .entry = FILE_OK(hash_a)},
                          {.path = "\xC3\xA9", .entry = FILE_OK(hash_a)}};
    object now[] = {
        {.path = "a", .entry = DIRECTORY},         {.path = "a-b", .entry = FILE_OK(hash_a)},
        {.path = "a/b", .entry = FILE_OK(hash_a)}, {.path = "d", .entry = FILE_OK(hash_a)},
        {.path = "z", .entry = FILE_OK(hash_a)},   {.path = "\xC3\xA9", .entry = FILE_OK(hash_a)}};
    compare(old, COUNT(old), now, COUNT(now));
    CHECK_STR(output, "NEW a-b\nNEW a/b\nDEL a/c\nNEW z\n");
    CHECK(totals.results[FIM_RESULT_OK] == 3);
    compare(old, COUNT(old), NULL, 0);
    CHECK(totals.results[FIM_RESULT_DELETED] == 4);
    compare(NULL, 0, NULL, 0);
    CHECK(exit_code() == 0);
}

static void test_baseline_exclusions(void) {
    const object old[] = {{.path = "a", .entry = FILE_OK(hash_a)},
                          {.path = "cache", .entry = FILE_OK(hash_a)}};
    object now[] = {{.path = "a", .entry = FILE_OK(hash_a)},
                    {.path = "a.log", .excluded = FIM_EXCLUDED},
                    {.path = "cache", .entry = DIRECTORY, .excluded = FIM_EXCLUDED}};
    compare(old, 1, now, 3);
    CHECK_STR(output, "");
    CHECK(totals.excluded == 2 && exit_code() == 0);
    /* "cache/" matches the directory, but not the file that the baseline has. */
    compare(old, 2, now, 3);
    CHECK_STR(output, "MOD cache: type: regular -> directory\n");
    CHECK(totals.excluded == 1 && exit_code() == 1);

    /* The baseline itself is excluded as a regular file. Before, a directory was there. */
    const object before[] = {{.path = "b.fim", .entry = DIRECTORY}};
    object after[] = {
        {.path = "b.fim", .entry = {.type = FIM_TYPE_REGULAR}, .excluded = FIM_EXCLUDED}};
    compare(before, 1, after, 1);
    CHECK_STR(output, "MOD b.fim: type: directory -> regular\n");
}

static void test_scan_exclusions(void) {
    const object old[] = {{.path = "a", .entry = FILE_OK(hash_a)},
                          {.path = "dir", .entry = DIRECTORY},
                          {.path = "dir/x.tmp", .entry = FILE_OK(hash_a)},
                          {.path = "dir/y", .entry = FILE_OK(hash_a)},
                          {.path = "gone.tmp", .entry = FILE_OK(hash_a)}};
    object now[] = {{.path = "a", .entry = FILE_OK(hash_a)},
                    {.path = "dir", .entry = DIRECTORY, .excluded = FIM_EXCLUDED_EXTRA},
                    {.path = "new.tmp", .excluded = FIM_EXCLUDED_EXTRA}};
    patterns[0] = "*.tmp";
    patterns[1] = "dir/";
    patterns[2] = "unused";
    pattern_count = 3;
    compare(old, COUNT(old), now, COUNT(now));
    CHECK_STR(output, "SKIP dir: excluded by this scan\n"
                      "SKIP dir/x.tmp: excluded by this scan\n"
                      "SKIP dir/y: excluded by this scan\n"
                      "SKIP gone.tmp: excluded by this scan\n"
                      "SKIP new.tmp: excluded by this scan\n");
    CHECK(pattern_hits[0] == 3 && pattern_hits[1] == 3 && pattern_hits[2] == 0);
    CHECK(exit_code() == 3 && !totals.differences);

    /* Even the directory is gone. */
    compare(old + 1, 3, NULL, 0);
    CHECK(totals.results[FIM_RESULT_SKIPPED] == 3 && totals.results[FIM_RESULT_DELETED] == 0);

    /* A new file that is hidden also makes the result incomplete; a pattern without matches not. */
    compare(NULL, 0, now + 2, 1);
    CHECK(exit_code() == 3);
    compare(old, 1, now, 1);
    CHECK(exit_code() == 0);
    pattern_count = 0;
}

#define SIZED(hash_text, bytes)                                                                    \
    { .type = FIM_TYPE_REGULAR, .hash = (hash_text), .has_size = true, .size = (bytes) }

static void test_renames(void) {
    const object a = {.path = "a", .entry = SIZED(hash_a, 5)};
    const object b = {.path = "b", .entry = SIZED(hash_a, 5)};
    object y = {.path = "y", .entry = SIZED(hash_a, 5)};
    object z = {.path = "z", .entry = SIZED(hash_a, 5)};
    object before_a = {.path = "A0", .entry = SIZED(hash_a, 5)};

    compare(&a, 1, &y, 1);
    CHECK_STR(output, "REN a -> y\n");
    CHECK(exit_code() == 1 && totals.results[FIM_RESULT_RENAMED] == 1);
    CHECK(totals.results[FIM_RESULT_NEW] == 0 && totals.results[FIM_RESULT_DELETED] == 0);
    compare(&a, 1, &before_a, 1); /* the new path can come first */
    CHECK_STR(output, "REN a -> A0\n");

    object changed = y;
    changed.entry.has_mode = true;
    changed.entry.mode = 04755;
    object with_mode = a;
    with_mode.entry.has_mode = true;
    with_mode.entry.mode = 0755;
    compare(&with_mode, 1, &changed, 1);
    CHECK_STR(output, "REN a -> y: mode\n");

    /* Not unique on one side or the other. */
    const object two[] = {a, b};
    object two_new[] = {y, z};
    compare(two, 2, &y, 1);
    CHECK_STR(output, "DEL a\nDEL b\nNEW y\n");
    compare(&a, 1, two_new, 2);
    CHECK_STR(output, "DEL a\nNEW y\nNEW z\n");
    /* A copy that is still there says nothing about which file was renamed. */
    object kept[] = {b, y};
    compare(two, 2, kept, 2);
    CHECK_STR(output, "REN a -> y\n");

    const object two_files[] = {a, {.path = "b", .entry = SIZED(hash_b, 5)}};
    object two_renamed[] = {{.path = "y", .entry = SIZED(hash_b, 5)}, z};
    compare(two_files, 2, two_renamed, 2);
    CHECK_STR(output, "REN b -> y\nREN a -> z\n");

    /* Empty files, another size (so not read), other content of the same size. */
    const object empty = {.path = "a", .entry = SIZED(hash_a, 0)};
    object new_empty = {.path = "y", .entry = SIZED(hash_a, 0)};
    compare(&empty, 1, &new_empty, 1);
    CHECK_STR(output, "DEL a\nNEW y\n");
    CHECK(!content_was_read);
    object longer = {.path = "y", .entry = SIZED(hash_a, 6)};
    compare(&a, 1, &longer, 1);
    CHECK_STR(output, "DEL a\nNEW y\n");
    CHECK(!content_was_read);
    object other = {.path = "y", .entry = SIZED(hash_b, 5)};
    compare(&a, 1, &other, 1);
    CHECK_STR(output, "DEL a\nNEW y\n");
    CHECK(content_was_read);

    /* A new file that cannot be hashed. It has no baseline digest that would stay unchecked. */
    object changing = {.path = "y", .entry = FAILED(FIM_TYPE_REGULAR, FIM_ERR_CHANGED)};
    changing.entry.has_size = true;
    changing.entry.size = 5;
    compare(&a, 1, &changing, 1);
    CHECK_STR(output, "DEL a\nNEW y\n");
    CHECK(exit_code() == 1);
    changing.entry.error = FIM_ERR_IO;
    compare(&a, 1, &changing, 1);
    CHECK_STR(output, "DEL a\nERR y: not in the baseline; I/O error\n");
    CHECK(exit_code() == 3);

    /* No digest in the baseline, so nothing to compare with. */
    object denied = {.path = "a", .entry = FAILED(FIM_TYPE_REGULAR, FIM_ERR_PERMISSION)};
    compare(&denied, 1, &y, 1);
    CHECK_STR(output, "DEL a: error in the baseline: permission denied\nNEW y\n");
    /* A rename does not hide that something else was not checked. */
    const object with_error[] = {a, {.path = "b", .entry = SIZED(hash_b, 5)}};
    object error_now[] = {{.path = "b", .entry = FAILED(FIM_TYPE_REGULAR, FIM_ERR_PERMISSION)}, y};
    compare(with_error, 2, error_now, 2);
    CHECK_STR(output, "ERR b: permission denied\nREN a -> y\n");
    CHECK(exit_code() == 3 && totals.differences);
}

static void test_similar_names(void) {
    const object old[] = {{.path = "README", .entry = SIZED(hash_a, 5)},
                          {.path = "gone", .entry = SIZED(hash_b, 5)}};
    object now[] = {{.path = "moved", .entry = SIZED(hash_b, 5)},
                    {.path = "readme", .entry = SIZED(hash_a, 5)}};
    const char *unmerged = "DEL README\nREN gone -> moved\nNEW readme\n";
    /* Never a rename, but a warning only where the filesystem can have caused it. */
    compare(old, 2, now, 2);
    CHECK_STR(output, unmerged);
    CHECK_STR(similar, "");
    baseline_platform = FIM_PLATFORM_MACOS;
    compare(old, 2, now, 2);
    CHECK_STR(output, unmerged);
    CHECK_STR(similar, "README~readme 1\n");
    scanned_platform = FIM_PLATFORM_MACOS;
    compare(old, 2, now, 2);
    CHECK_STR(similar, "README~readme 1\n");

    const object several[] = {{.path = "A/x"}, {.path = "caf\xC3\xA9"}, {.path = "\xFF"}};
    object several_now[] = {
        {.path = "a/X"}, {.path = "a/x"}, {.path = "cafe\xCC\x81"}, {.path = "\xFE"}};
    compare(several, 3, several_now, 4);
    CHECK_STR(similar, "A/x~a/X 1\nA/x~a/x 1\ncaf\xC3\xA9~cafe\xCC\x81 2\n");
    baseline_platform = scanned_platform = FIM_PLATFORM_LINUX;
}

int main(void) {
    baseline_platform = scanned_platform = FIM_PLATFORM_LINUX;
    test_table();
    test_metadata();
    test_error_metadata();
    test_streams();
    test_xattrs();
    test_unseen_directories();
    test_order();
    test_baseline_exclusions();
    test_scan_exclusions();
    test_renames();
    test_similar_names();
    return TEST_RESULT();
}
