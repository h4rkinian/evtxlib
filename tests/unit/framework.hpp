// SPDX-License-Identifier: MIT
//
// A minimal test framework: no dependency to fetch, nothing to install.
//   TEST(name) { CHECK(cond); CHECK_EQ(a, b); REQUIRE(cond); }
#pragma once
#include <cstdio>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace unit {

struct test_case {
    const char* name;
    std::function<void()> body;
};

inline std::vector<test_case>& registry() {
    static std::vector<test_case> all;
    return all;
}

struct registrar {
    registrar(const char* name, std::function<void()> body) { registry().push_back({name, std::move(body)}); }
};

inline int& failures() {
    static int n = 0;
    return n;
}

struct stop_test {};  // thrown by REQUIRE

template <class T>
std::string show(const T& v) {
    std::ostringstream os;
    if constexpr (requires { os << v; }) os << v;
    else os << "(unprintable)";
    return os.str();
}

inline void fail(const char* file, int line, const std::string& what) {
    ++failures();
    std::printf("    FAILED %s:%d: %s\n", file, line, what.c_str());
}

} // namespace unit

#define UNIT_CAT2(a, b) a##b
#define UNIT_CAT(a, b) UNIT_CAT2(a, b)
#define TEST(name)                                                                        \
    static void UNIT_CAT(test_body_, name)();                                             \
    static const unit::registrar UNIT_CAT(test_reg_, name)(#name, UNIT_CAT(test_body_, name)); \
    static void UNIT_CAT(test_body_, name)()

#define CHECK(cond)                                                    \
    do {                                                               \
        if (!(cond)) unit::fail(__FILE__, __LINE__, "CHECK(" #cond ")"); \
    } while (0)

// Copies, not references: `CHECK_EQ(f().value(), x)` would otherwise bind to
// a reference into a temporary that is gone by the comparison.
#define CHECK_EQ(a, b)                                                                                 \
    do {                                                                                               \
        const auto unit_a = (a);                                                                       \
        const auto unit_b = (b);                                                                       \
        if (!(unit_a == unit_b))                                                                       \
            unit::fail(__FILE__, __LINE__,                                                             \
                       "CHECK_EQ(" #a ", " #b "): " + unit::show(unit_a) + " != " + unit::show(unit_b)); \
    } while (0)

#define REQUIRE(cond)                                                    \
    do {                                                                 \
        if (!(cond)) {                                                   \
            unit::fail(__FILE__, __LINE__, "REQUIRE(" #cond ")");        \
            throw unit::stop_test{};                                     \
        }                                                                \
    } while (0)
