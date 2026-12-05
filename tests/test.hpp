#pragma once
// ============================================================================
// test.hpp - a tiny unit-test framework (no external dependencies)
//
//   TEST(name) { CHECK(cond); CHECK_EQ(a, b); CHECK_NEAR(a, b, eps); }
//   int main() { return netproto_test::run_all(); }   // or use TEST_MAIN()
//
// A failing CHECK records the failure and the test keeps going, so one run
// reports every broken assertion.
// ============================================================================

#include <cmath>
#include <cstdint>
#include <type_traits>
#include <cstdio>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace netproto_test {

struct Case {
    const char* name;
    std::function<void()> fn;
};

inline std::vector<Case>& cases() {
    static std::vector<Case> v;
    return v;
}
inline int& failures() {
    static int f = 0;
    return f;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) { cases().push_back({name, std::move(fn)}); }
};

inline void fail(const char* file, int line, const std::string& what) {
    ++failures();
    std::fprintf(stderr, "    FAIL %s:%d: %s\n", file, line, what.c_str());
}

template <typename T>
std::string show(const T& v) {
    std::ostringstream o;
    if constexpr (std::is_same_v<T, std::uint8_t> || std::is_same_v<T, std::int8_t>) o << int(v);
    else o << v;
    return o.str();
}

inline int run_all() {
    int failed_cases = 0;
    for (const Case& c : cases()) {
        int before = failures();
        c.fn();
        bool ok = failures() == before;
        if (!ok) ++failed_cases;
        std::printf("  %s %s\n", ok ? "ok  " : "FAIL", c.name);
    }
    std::printf("%zu tests, %d failed\n", cases().size(), failed_cases);
    return failed_cases == 0 ? 0 : 1;
}

} // namespace netproto_test

#define NP_CAT2(a, b) a##b
#define NP_CAT(a, b) NP_CAT2(a, b)

#define TEST(name)                                                                       \
    static void NP_CAT(test_fn_, name)();                                                \
    static netproto_test::Registrar NP_CAT(test_reg_, name)(#name, NP_CAT(test_fn_, name)); \
    static void NP_CAT(test_fn_, name)()

#define CHECK(cond) \
    do { if (!(cond)) netproto_test::fail(__FILE__, __LINE__, "CHECK(" #cond ")"); } while (0)

#define CHECK_EQ(a, b)                                                                                    \
    do {                                                                                                  \
        auto&& np_a = (a);                                                                                \
        auto&& np_b = (b);                                                                                \
        if (!(np_a == np_b))                                                                              \
            netproto_test::fail(__FILE__, __LINE__,                                                       \
                                #a " == " #b " (" + netproto_test::show(np_a) + " vs " + netproto_test::show(np_b) + ")"); \
    } while (0)

#define CHECK_NEAR(a, b, eps)                                                                             \
    do {                                                                                                  \
        double np_a = (a), np_b = (b);                                                                    \
        if (std::fabs(np_a - np_b) > (eps))                                                               \
            netproto_test::fail(__FILE__, __LINE__,                                                       \
                                #a " ~= " #b " (" + std::to_string(np_a) + " vs " + std::to_string(np_b) + ")"); \
    } while (0)

#define TEST_MAIN() \
    int main() { return netproto_test::run_all(); }
