// SPDX-License-Identifier: MIT
#include "framework.hpp"

#include <cstring>
#include <exception>

int main(int argc, char** argv) {
    const char* only = argc > 1 ? argv[1] : nullptr;
    std::size_t run = 0;
    for (const unit::test_case& t : unit::registry()) {
        if (only != nullptr && std::strstr(t.name, only) == nullptr) continue;
        ++run;
        const int before = unit::failures();
        try {
            t.body();
        } catch (const unit::stop_test&) {
        } catch (const std::exception& e) {
            unit::fail(__FILE__, __LINE__, std::string("unexpected exception: ") + e.what());
        }
        std::printf("%s %s\n", unit::failures() == before ? "ok  " : "FAIL", t.name);
    }
    std::printf("%zu test(s), %d failure(s)\n", run, unit::failures());
    return unit::failures() == 0 && run != 0 ? 0 : 1;
}
