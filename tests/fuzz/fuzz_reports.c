/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzz target for the report parser. Any input is allowed to be rejected. One that is accepted
 * must be written and read back without any change.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "reporting/csv.h"
#include "reporting/report.h"
#include "reporting/text.h"

static void require(int condition, const char *what) {
    if (!condition) {
        (void)fprintf(stderr, "fuzz_reports: %s\n", what);
        abort();
    }
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    fim_report report;
    fim_baseline_error error;
    if (fim_report_parse((const char *)data, size, &report, &error) != FIM_OK) {
        return 0;
    }
    /* The other forms never fail, whatever the names are. */
    fim_buffer text = {0};
    fim_text_header(&text, &report);
    fim_text_findings(&text, &report.findings, true);
    fim_text_summary(&text, &report, false);
    fim_text_warnings(&text, &report, "");
    fim_text_similar_names(&text, &report, "");
    fim_csv_findings(&text, &report.findings);
    require(text.status == FIM_OK, "cannot convert");
    fim_buffer_free(&text);

    char *first;
    size_t first_size;
    require(fim_report_write(&report, true, &first, &first_size) == FIM_OK, "cannot write");
    fim_report_free(&report);

    char *second;
    size_t second_size;
    require(fim_report_parse(first, first_size, &report, &error) == FIM_OK, "cannot read back");
    require(fim_report_write(&report, true, &second, &second_size) == FIM_OK, "cannot write again");
    fim_report_free(&report);

    require(first_size == second_size && memcmp(first, second, first_size) == 0, "not the same");
    free(first);
    free(second);
    return 0;
}
