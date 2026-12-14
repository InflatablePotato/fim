/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_REPORTING_REPORT_JSON_H
#define FIM_REPORTING_REPORT_JSON_H

/* What reports and "fim info" have in common in JSON. */

#include "baseline/json.h"
#include "reporting/report.h"

/*
 * Adds the member that describes a baseline, spec section 6.6, and sets *object to it. The text in
 * source must outlive the document.
 */
fim_status fim_report_add_source(fim_json_writer *w, yyjson_mut_val *root, const char *key,
                                 const fim_report_source *source, yyjson_mut_val **object);

#endif
