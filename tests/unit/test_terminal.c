/* SPDX-License-Identifier: Apache-2.0 */
#include "cli/terminal.h"
#include "core/progress.h"
#include "test.h"

static const char *text(uint64_t files, uint64_t bytes) {
    static char buffer[FIM_PROGRESS_TEXT_SIZE];
    fim_progress_text(files, bytes, buffer);
    return buffer;
}

static uint64_t seen_files;
static uint64_t seen_bytes;

static void watch(uint64_t files, uint64_t bytes) {
    seen_files = files;
    seen_bytes = bytes;
}

int main(void) {
    CHECK_STR(text(0, 0), "Scanning... 0 files, 0 bytes");
    CHECK_STR(text(999, 999), "Scanning... 999 files, 999 bytes");
    CHECK_STR(text(1000, 1000), "Scanning... 1,000 files, 1.0 KB");
    CHECK_STR(text(12345, 6749999999), "Scanning... 12,345 files, 6.7 GB");
    CHECK_STR(text(123456, 999999), "Scanning... 123,456 files, 999.9 KB");
    CHECK_STR(text(1234567, 1000000), "Scanning... 1,234,567 files, 1.0 MB");
    CHECK_STR(text(UINT64_MAX, UINT64_MAX),
              "Scanning... 18,446,744,073,709,551,615 files, 18.4 EB");

    fim_progress_watch(watch);
    fim_progress_add(1, 0);
    fim_progress_add(0, 70000);
    fim_progress_add(2, 5);
    CHECK(seen_files == 3 && seen_bytes == 70005);
    fim_progress_watch(NULL);
    fim_progress_add(1, 1);
    CHECK(seen_files == 3);
    fim_progress_watch(watch);
    fim_progress_add(1, 1);
    CHECK(seen_files == 1 && seen_bytes == 1);
    return TEST_RESULT();
}
