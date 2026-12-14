/* The precedence of exit codes, spec section 7.3. */
#include "core/status.h"
#include "reporting/report.h"
#include "test.h"

int main(void) {
    /* From the least to the most serious. A usage error ends everything. */
    static const int order[] = {FIM_EXIT_OK,       FIM_EXIT_DIFFERENCES, FIM_EXIT_IO,
                                FIM_EXIT_BASELINE, FIM_EXIT_SIGNATURE,   FIM_EXIT_USAGE};
    enum { COUNT = sizeof order / sizeof order[0] };
    for (int i = 0; i < COUNT; i++) {
        for (int j = 0; j < COUNT; j++) {
            CHECK(fim_exit_code_worst(order[i], order[j]) == order[i > j ? i : j]);
        }
    }
    /* Only a signature that does not vouch for the baseline gives 5. */
    CHECK(fim_status_exit_code(FIM_ERR_SIGNATURE) == 5);
    CHECK(fim_status_exit_code(FIM_ERR_KEY) == 3 && fim_status_exit_code(FIM_ERR_PASSPHRASE) == 3 &&
          fim_status_exit_code(FIM_ERR_KEY_EXPOSED) == 3);
    CHECK(fim_report_exit_code(false, false) == 0);
    CHECK(fim_report_exit_code(true, false) == 1);
    CHECK(fim_report_exit_code(false, true) == 3);
    CHECK(fim_report_exit_code(true, true) == 3);
    return TEST_RESULT();
}
