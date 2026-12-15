/* SPDX-License-Identifier: Apache-2.0 */
#include "core/progress.h"

#include <stddef.h>

static fim_progress_watcher current;
static uint64_t total_files;
static uint64_t total_bytes;

void fim_progress_watch(fim_progress_watcher watcher) {
    current = watcher;
    total_files = 0;
    total_bytes = 0;
}

void fim_progress_add(uint64_t files, uint64_t bytes) {
    total_files += files;
    total_bytes += bytes;
    if (current != NULL) {
        current(total_files, total_bytes);
    }
}
