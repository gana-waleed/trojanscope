// test_main.cpp - runs every registered test and prints a summary.
#include <exception>

#include "test_framework.h"

int main() {
    int failedTests = 0;
    for (const testing::TestCase& test : testing::registry()) {
        const int failuresBefore = testing::counters().failures;
        try {
            test.body();
        } catch (const testing::AbortTest&) {
            // REQUIRE already recorded the failure.
        } catch (const std::exception& error) {
            testing::record(false, std::string("unexpected exception: ") + error.what(), test.name, 0);
        }
        const bool passed = testing::counters().failures == failuresBefore;
        failedTests += passed ? 0 : 1;
        std::cout << (passed ? "[PASS] " : "[FAIL] ") << test.name << "\n";
    }
    const testing::Counters& c = testing::counters();
    const int total = static_cast<int>(testing::registry().size());
    std::cout << "\n" << (total - failedTests) << "/" << total << " tests passed, " << c.checks << " checks, "
              << c.failures << " failed checks\n";
    return failedTests == 0 ? 0 : 1;
}
