/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_PROGRESS_H
#define FIM_CORE_PROGRESS_H

/* Counts what has been done, for a display during long operations. */

#include <stdint.h>

/* Called often, so it has to return quickly. */
typedef void (*fim_progress_watcher)(uint64_t files, uint64_t bytes);

/* Starts counting from zero. NULL stops calling the watcher. */
void fim_progress_watch(fim_progress_watcher watcher);

/* Adds objects that have been found and bytes that have been hashed. */
void fim_progress_add(uint64_t files, uint64_t bytes);

#endif
