// test_framework.h - a deliberately tiny unit-test harness (no external deps).
//
//   TEST(name) { CHECK(x); CHECK_EQ(a, b); CHECK_NEAR(a, b, tol); REQUIRE(x); }
//
// TEST registers the function in a global list through a static object's
// constructor; test_main.cpp runs every registered test and prints a summary.
// CHECK records a failure and continues; REQUIRE stops the current test (use
// it when later checks would crash, e.g. before indexing a vector).
#ifndef TROJANSCOPE_TEST_FRAMEWORK_H
#define TROJANSCOPE_TEST_FRAMEWORK_H

#include <cmath>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace testing {

struct TestCase {
    const char* name;
    void (*body)();
};

// Function-local static: avoids the "static initialization order fiasco"
// between registrars in different .cpp files.
inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(const char* name, void (*body)()) { registry().push_back({name, body}); }
};

struct Counters {
    int checks = 0;
    int failures = 0;
};

inline Counters& counters() {
    static Counters c;
    return c;
}

// Thrown by REQUIRE to leave the current test.
struct AbortTest {};

inline bool record(bool ok, const std::string& description, const char* file, int line) {
    ++counters().checks;
    if (!ok) {
        ++counters().failures;
        std::cout << "    FAILED " << file << ":" << line << ": " << description << "\n";
    }
    return ok;
}

template <typename A, typename B>
bool checkEqual(const A& actual, const B& expected, const char* actualText, const char* expectedText,
                const char* file, int line) {
    if (actual == expected) {
        return record(true, "", file, line);
    }
    std::ostringstream message;
    message << actualText << " == " << expectedText << "  (got: " << actual << ", expected: " << expected << ")";
    return record(false, message.str(), file, line);
}

inline bool checkNear(double actual, double expected, double tolerance, const char* actualText,
                      const char* expectedText, const char* file, int line) {
    if (std::fabs(actual - expected) <= tolerance) {
        return record(true, "", file, line);
    }
    std::ostringstream message;
    message << actualText << " ~= " << expectedText << "  (got: " << actual << ", expected: " << expected
            << ", tolerance: " << tolerance << ")";
    return record(false, message.str(), file, line);
}

}  // namespace testing

#define TEST(name)                                                         \
    static void name();                                                    \
    static const ::testing::Registrar name##_registrar(#name, &name);      \
    static void name()

#define CHECK(condition) ::testing::record(static_cast<bool>(condition), #condition, __FILE__, __LINE__)
#define CHECK_EQ(actual, expected) \
    ::testing::checkEqual((actual), (expected), #actual, #expected, __FILE__, __LINE__)
#define CHECK_NEAR(actual, expected, tolerance) \
    ::testing::checkNear((actual), (expected), (tolerance), #actual, #expected, __FILE__, __LINE__)
#define REQUIRE(condition)                    \
    do {                                      \
        if (!CHECK(condition)) {              \
            throw ::testing::AbortTest{};     \
        }                                     \
    } while (false)

// Checks that 'statement' throws an exception of type 'ExceptionType'.
#define CHECK_THROWS_AS(statement, ExceptionType)                                              \
    do {                                                                                       \
        bool caughtExpected = false;                                                           \
        try {                                                                                  \
            statement;                                                                         \
        } catch (const ExceptionType&) {                                                       \
            caughtExpected = true;                                                             \
        } catch (...) {                                                                        \
        }                                                                                      \
        ::testing::record(caughtExpected, #statement " throws " #ExceptionType, __FILE__, __LINE__); \
    } while (false)

#endif  // TROJANSCOPE_TEST_FRAMEWORK_H
