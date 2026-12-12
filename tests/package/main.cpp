// Builds against the installed package and prints every event of a log.
#include <evtx/events.hpp>
#include <evtx/system.hpp>

#include <cstdio>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    evtx::file f;
    f.open(argv[1]);
    std::size_t n = 0;
    for (const evtx::event& e : evtx::events(f)) {
        if (n++ < 3)
            std::printf("%llu %s %u\n", static_cast<unsigned long long>(e.rec->identifier),
                        evtx::read_system_properties(e.root).provider_name.c_str(),
                        evtx::read_system_properties(e.root).event_id);
    }
    std::printf("%zu events\n", n);
    return 0;
}
