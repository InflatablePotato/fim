/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CORE_INTERRUPT_H
#define FIM_CORE_INTERRUPT_H

#include <stdbool.h>

/*
 * From now on, Ctrl-C or a request to terminate sets a flag instead of ending the process, so that
 * the current command can stop cleanly. A second one ends the process.
 */
void fim_interrupt_init(void);

/* Long operations check this often, and return FIM_ERR_INTERRUPTED if it is true. */
bool fim_interrupted(void);

#endif
