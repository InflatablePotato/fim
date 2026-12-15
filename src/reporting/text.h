/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_REPORTING_TEXT_H
#define FIM_REPORTING_TEXT_H

/* The parts of the text output. Failures are remembered by the buffer. */

#include "reporting/buffer.h"
#include "reporting/report.h"

void fim_text_field(fim_buffer *b, const char *label, const char *text);

/* Whether the signature was checked, and with which key. */
void fim_text_signature(fim_buffer *b, const fim_signature_info *signature);

/* Two lines: the exclusions and the other options of a baseline. */
void fim_text_options(fim_buffer *b, const fim_baseline_options *options);
/* The first of these lines, only if something is excluded. */
void fim_text_active_exclusions(fim_buffer *b, const fim_baseline_options *options);
void fim_text_no_digest(fim_buffer *b, const fim_baseline_counts *counts);

/* Everything that "fim info" shows about a baseline. */
void fim_text_baseline(fim_buffer *b, const char *file, const fim_signature_info *signature,
                       const fim_baseline *baseline);

/* Whether everything could be read when the baseline was made. */
void fim_text_complete(fim_buffer *b, const fim_baseline *baseline);

/* What is special about a finding, such as the fields that differ. Often nothing. */
void fim_text_detail(fim_buffer *b, const fim_finding *finding);

/* The parts of a report, in this order. The last two take it after fim_report_finish. */
void fim_text_header(fim_buffer *b, const fim_report *report);
void fim_text_findings(fim_buffer *b, const fim_findings *findings, bool color);
void fim_text_summary(fim_buffer *b, const fim_report *report, bool quiet);

/* One line for each warning, starting with prefix. The second kind is known only at the end. */
void fim_text_warnings(fim_buffer *b, const fim_report *report, const char *prefix);
void fim_text_similar_names(fim_buffer *b, const fim_report *report, const char *prefix);

/* Starts and ends a colour for a result. */
void fim_text_color(fim_buffer *b, fim_result result, bool color);
void fim_text_color_end(fim_buffer *b, bool color);

#endif
