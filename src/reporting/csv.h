/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_REPORTING_CSV_H
#define FIM_REPORTING_CSV_H

/* Tables with one line for each entry, spec section 4.7. Failures are remembered by the buffer. */

#include "reporting/buffer.h"
#include "reporting/report.h"

void fim_csv_baseline(fim_buffer *b, const fim_baseline *baseline);
void fim_csv_findings(fim_buffer *b, const fim_findings *findings);

#endif
