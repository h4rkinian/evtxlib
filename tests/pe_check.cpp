// SPDX-License-Identifier: MIT
//
// pe_check -- validate the portable resource reader against the Windows loader.
//
// For every binary any registered provider names (message, parameter and
// resource files): every message of the message table evtxlib picks is
// compared with FormatMessageW(FROM_HMODULE | IGNORE_INSERTS) through
// LoadLibraryExW, and the WEVT_TEMPLATE resource is compared byte for byte
// with FindResourceW. Windows only, since Windows is the reference.
#include "evtx/messages.hpp"
#include "evtx/pe.hpp"

#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <vector>

#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <windows.h>

namespace {

std::wstring widen(const std::string& s) {
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string narrow(const std::wstring& w) {
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::string trim(std::string_view s) {
    std::size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return std::string(s.substr(b, e - b));
}

std::vector<std::string> split(const std::string& list) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= list.size()) {
        const auto sep = list.find(';', start);
        const std::string piece = trim(list.substr(start, sep == std::string::npos ? std::string::npos : sep - start));
        if (!piece.empty()) out.push_back(piece);
        if (sep == std::string::npos) break;
        start = sep + 1;
    }
    return out;
}

std::optional<std::string> windows_message(HMODULE h, std::uint32_t id) {
    LPWSTR buffer = nullptr;
    const DWORD n = ::FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS |
                                         FORMAT_MESSAGE_ALLOCATE_BUFFER,
                                     h, id, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    if (n == 0 || buffer == nullptr) return std::nullopt;
    std::string out = narrow(std::wstring(buffer, n));
    ::LocalFree(buffer);
    return trim(out);
}

std::vector<std::uint8_t> windows_wevt(HMODULE h) {
    std::vector<std::uint8_t> out;
    HRSRC r = ::FindResourceW(h, MAKEINTRESOURCEW(1), L"WEVT_TEMPLATE");
    if (r == nullptr) return out;
    const DWORD size = ::SizeofResource(h, r);
    HGLOBAL g = ::LoadResource(h, r);
    const auto* p = g != nullptr ? static_cast<const std::uint8_t*>(::LockResource(g)) : nullptr;
    if (p != nullptr) out.assign(p, p + size);
    return out;
}

} // namespace

int main(int argc, char** argv) {
    const bool verbose = argc > 1 && std::string(argv[1]) == "-v";
    evtx::message_catalog catalog;
    const std::size_t providers = catalog.load_from_registry();

    std::set<std::string> message_binaries, resource_binaries;
    for (const evtx::provider_info& p : catalog.providers()) {
        for (const std::string& b : split(p.message_file)) message_binaries.insert(b);
        for (const std::string& b : split(p.parameter_file)) message_binaries.insert(b);
        for (const std::string& b : split(p.resource_file)) resource_binaries.insert(b);
    }

    evtx::resource_library lib;
    std::string langs;
    for (const std::string& l : lib.ui_languages()) langs += l + " ";
    std::printf("%zu providers; %zu message binaries, %zu resource binaries; UI languages: %s\n", providers,
                message_binaries.size(), resource_binaries.size(), langs.c_str());

    std::size_t compared = 0, identical = 0, differing = 0, missing_windows = 0;
    std::size_t binaries_ok = 0, loader_only = 0, ours_only = 0, neither = 0;
    std::map<std::string, std::size_t> differ_by_binary;
    int shown = 0;
    for (const std::string& b : message_binaries) {
        HMODULE h = ::LoadLibraryExW(widen(b).c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        const auto table = lib.message_table(b);
        if (!table) {
            // Does Windows find messages where we found no table? Probe the
            // first few ids of typical tables.
            bool windows_has = false;
            if (h != nullptr)
                for (std::uint32_t probe : {1u, 100u, 1000u, 0x40000001u, 0xC0000001u, 0x80000001u})
                    if (windows_message(h, probe)) windows_has = true;
            (windows_has ? loader_only : neither) += 1;
            if (windows_has && verbose) std::printf("  Windows has messages, we found no table: %s\n", b.c_str());
            if (h != nullptr) ::FreeLibrary(h);
            continue;
        }
        if (h == nullptr) {
            ++ours_only;
            if (verbose)
                std::printf("  only we read a message table (LoadLibraryEx error %lu): %s\n", ::GetLastError(),
                            b.c_str());
            continue;
        }
        bool all_same = true;
        evtx::for_each_message(table->resource, [&](std::uint32_t id, std::string_view) {
            const auto ours = lib.message(b, id);
            const auto theirs = windows_message(h, id);
            ++compared;
            if (!theirs) {
                // Windows refuses this text; so should we.
                if (ours) {
                    ++differing;
                    ++differ_by_binary[b];
                    if (shown++ < 12)
                        std::printf("  WINDOWS FAILS, WE DO NOT: %s id 0x%08x: %.120s\n", b.c_str(), id,
                                    ours->c_str());
                } else {
                    ++missing_windows;
                }
                all_same = false;
                return;
            }
            if (ours && *ours == *theirs) {
                ++identical;
                return;
            }
            ++differing;
            all_same = false;
            ++differ_by_binary[b];
            if (shown++ < 6)
                std::printf("  DIFFERS %s id 0x%08x\n    ours   : %.160s\n    Windows: %.160s\n", b.c_str(), id,
                            ours ? ours->c_str() : "(none)", theirs->c_str());
        });
        binaries_ok += all_same;
        ::FreeLibrary(h);
    }

    std::size_t wevt_same = 0, wevt_differ = 0, wevt_both_none = 0;
    for (const std::string& b : resource_binaries) {
        HMODULE h = ::LoadLibraryExW(widen(b).c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        const std::vector<std::uint8_t> theirs = h != nullptr ? windows_wevt(h) : std::vector<std::uint8_t>{};
        const std::vector<std::uint8_t> ours = lib.wevt_template(b);
        if (theirs.empty() && ours.empty()) ++wevt_both_none;
        else if (theirs == ours) ++wevt_same;
        else {
            ++wevt_differ;
            if (verbose || wevt_differ <= 5)
                std::printf("  WEVT_TEMPLATE differs: %s (ours %zu bytes, Windows %zu)\n", b.c_str(), ours.size(),
                            theirs.size());
        }
        if (h != nullptr) ::FreeLibrary(h);
    }

    // Status codes: FORMAT_MESSAGE_FROM_SYSTEM against kernelbase.dll's table,
    // NTSTATUS against ntdll's, every id of each.
    std::size_t status_compared = 0, status_same = 0;
    for (const char* module : {"kernelbase.dll", "ntdll.dll"}) {
        const bool system = std::string(module) == "kernelbase.dll";
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        const auto table = lib.message_table(module);
        if (!table) {
            std::printf("  no message table found for %s\n", module);
            continue;
        }
        evtx::for_each_message(table->resource, [&](std::uint32_t id, std::string_view) {
            LPWSTR buffer = nullptr;
            const DWORD n = ::FormatMessageW(
                (system ? FORMAT_MESSAGE_FROM_SYSTEM : FORMAT_MESSAGE_FROM_HMODULE) | FORMAT_MESSAGE_IGNORE_INSERTS |
                    FORMAT_MESSAGE_ALLOCATE_BUFFER,
                system ? nullptr : ntdll, id, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
            std::optional<std::string> theirs;
            if (n != 0 && buffer != nullptr) theirs = trim(narrow(std::wstring(buffer, n)));
            if (buffer != nullptr) ::LocalFree(buffer);
            // What message_catalog::status_message does for a system code.
            const std::uint32_t lookup = system && (id & 0xFFFF0000u) == 0x80070000u ? (id & 0xFFFFu) : id;
            const auto ours = lib.message(module, lookup);
            ++status_compared;
            if (ours == theirs) ++status_same;
            else if (shown++ < 12)
                std::printf("  STATUS DIFFERS %s 0x%08x\n    ours   : %.120s\n    Windows: %.120s\n", module, id,
                            ours ? ours->c_str() : "(none)", theirs ? theirs->c_str() : "(none)");
        });
    }
    std::printf("status codes: %zu compared, %zu identical\n", status_compared, status_same);

    std::printf("message tables: %zu binaries fully identical; %zu where only Windows finds messages; "
                "%zu where only we do; %zu with none\n",
                binaries_ok, loader_only, ours_only, neither);
    std::printf("messages: %zu compared, %zu identical, %zu differing, %zu that Windows and evtxlib both refuse\n",
                compared, identical, differing, missing_windows);
    for (const auto& [b, n] : differ_by_binary) std::printf("  %zu differing in %s\n", n, b.c_str());
    std::printf("WEVT_TEMPLATE: %zu identical, %zu differing, %zu absent in both\n", wevt_same, wevt_differ,
                wevt_both_none);
    return differing != 0 || wevt_differ != 0 || loader_only != 0 || status_same != status_compared ? 1 : 0;
}
