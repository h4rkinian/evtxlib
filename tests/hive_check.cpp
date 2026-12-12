// SPDX-License-Identifier: MIT
//
// hive_check -- validate the registry hive reader and the offline provider
// catalog against Windows.
//
// No admin rights are needed: RegLoadAppKey lets any user create a private
// hive file, written by Windows' own registry code. Three are built:
//   software.hiv  the provider registrations (WINEVT\Publishers) and the
//                 environment values a SOFTWARE hive holds, copied from this
//                 machine's registry;
//   system.hiv    Select\Current, the Session Manager environment and
//                 Services\EventLog, copied likewise;
//   stress.hiv    6,000 subkeys under one key (an "ri" index), values of
//                 every size boundary (inline, single cell, big data) and
//                 type, non-ASCII names.
// Then every key and value evtxlib reads from those files is compared with
// what Windows reads from them, and the provider catalog built from the hives
// with the one load_from_registry() builds from the live registry.
#include "evtx/messages.hpp"
#include "evtx/registry.hpp"

#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <windows.h>

namespace {

std::string narrow(const std::wstring& w) {
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::string lower(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}

HKEY create(HKEY parent, const wchar_t* path) {
    HKEY k = nullptr;
    ::RegCreateKeyExW(parent, path, 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &k, nullptr);
    return k;
}

/// Copy what this user can read -- exactly what load_from_registry() sees.
std::size_t copy_tree(HKEY from, HKEY to) {
    std::size_t keys = 1;
    for (DWORD i = 0;; ++i) {
        wchar_t name[16384];
        DWORD name_len = 16384, type = 0, size = 0;
        LSTATUS st = ::RegEnumValueW(from, i, name, &name_len, nullptr, &type, nullptr, &size);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        std::vector<BYTE> data(size + 2);
        name_len = 16384;
        st = ::RegEnumValueW(from, i, name, &name_len, nullptr, &type, data.data(), &size);
        if (st == ERROR_SUCCESS) ::RegSetValueExW(to, name, 0, type, data.data(), size);
    }
    for (DWORD i = 0;; ++i) {
        wchar_t name[512];
        DWORD len = 512;
        const LSTATUS st = ::RegEnumKeyExW(from, i, name, &len, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        HKEY src = nullptr;
        if (::RegOpenKeyExW(from, name, 0, KEY_READ, &src) != ERROR_SUCCESS) continue;
        HKEY dst = create(to, name);
        keys += copy_tree(src, dst);
        ::RegCloseKey(dst);
        ::RegCloseKey(src);
    }
    return keys;
}

void copy_values(HKEY live_root, const wchar_t* live_path, HKEY hive, const wchar_t* path,
                 std::initializer_list<const wchar_t*> names) {
    HKEY src = nullptr;
    if (::RegOpenKeyExW(live_root, live_path, 0, KEY_READ, &src) != ERROR_SUCCESS) return;
    HKEY dst = create(hive, path);
    for (const wchar_t* n : names) {
        DWORD type = 0, size = 0;
        if (::RegQueryValueExW(src, n, nullptr, &type, nullptr, &size) != ERROR_SUCCESS) continue;
        std::vector<BYTE> data(size + 2);
        if (::RegQueryValueExW(src, n, nullptr, &type, data.data(), &size) == ERROR_SUCCESS)
            ::RegSetValueExW(dst, n, 0, type, data.data(), size);
    }
    ::RegCloseKey(dst);
    ::RegCloseKey(src);
}

HKEY load(const std::filesystem::path& file, REGSAM access) {
    HKEY root = nullptr;
    const LSTATUS st = ::RegLoadAppKeyW(file.c_str(), &root, access, 0, 0);
    if (st != ERROR_SUCCESS) {
        std::printf("RegLoadAppKey(%s) failed: %ld\n", file.string().c_str(), st);
        std::exit(2);
    }
    return root;
}

struct counts {
    std::size_t keys = 0, values = 0, mismatches = 0;
};

/// Walk a key in Windows' view and in evtxlib's, side by side.
void compare(HKEY win, const evtx::registry_hive::key& ours, const std::string& path, counts& c) {
    ++c.keys;
    const auto fail = [&](const std::string& what) {
        if (c.mismatches++ < 10) std::printf("  MISMATCH %s: %s\n", path.c_str(), what.c_str());
    };

    const std::vector<std::string> our_values = ours.value_names();
    std::vector<std::string> win_values;
    for (DWORD i = 0;; ++i) {
        wchar_t name[16384];
        DWORD len = 16384, type = 0, size = 0;
        const LSTATUS st = ::RegEnumValueW(win, i, name, &len, nullptr, &type, nullptr, &size);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        std::vector<BYTE> data(size);
        len = 16384;
        ::RegEnumValueW(win, i, name, &len, nullptr, &type, data.data(), &size);
        const std::string n = narrow(std::wstring(name, len));
        win_values.push_back(n);
        ++c.values;
        const auto v = ours.value(n);
        if (!v) fail("value '" + n + "' missing");
        else if (v->type != type) fail("value '" + n + "' type");
        else if (v->data != std::vector<std::uint8_t>(data.begin(), data.begin() + size))
            fail("value '" + n + "' data (" + std::to_string(v->data.size()) + " vs " + std::to_string(size) + " bytes)");
    }
    if (win_values != our_values) fail("value names or their order");

    const std::vector<evtx::registry_hive::key> our_keys = ours.subkeys();
    std::size_t i = 0;
    for (;; ++i) {
        wchar_t name[512];
        DWORD len = 512;
        const LSTATUS st = ::RegEnumKeyExW(win, static_cast<DWORD>(i), name, &len, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        const std::string n = narrow(std::wstring(name, len));
        if (i >= our_keys.size() || our_keys[i].name() != n) {
            fail("subkey " + std::to_string(i) + " '" + n + "'");
            continue;
        }
        HKEY child = nullptr;
        if (::RegOpenKeyExW(win, name, 0, KEY_READ, &child) == ERROR_SUCCESS) {
            compare(child, our_keys[i], path + "\\" + n, c);
            ::RegCloseKey(child);
        }
    }
    if (i != our_keys.size()) fail("subkey count " + std::to_string(i) + " vs " + std::to_string(our_keys.size()));
}

} // namespace

int main(int argc, char** argv) {
    const std::filesystem::path dir =
        argc > 1 ? std::filesystem::path(argv[1]) : std::filesystem::temp_directory_path() / "evtxlib-hive-check";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto software_file = dir / "software.hiv", system_file = dir / "system.hiv", stress_file = dir / "stress.hiv";

    // ---- build the hives with Windows' own registry code
    std::size_t copied = 0;
    {
        HKEY sw = load(software_file, KEY_ALL_ACCESS);
        copy_values(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", sw,
                    L"Microsoft\\Windows NT\\CurrentVersion", {L"SystemRoot"});
        copy_values(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", sw,
                    L"Microsoft\\Windows NT\\CurrentVersion\\ProfileList", {L"ProgramData", L"Public"});
        copy_values(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", sw,
                    L"Microsoft\\Windows\\CurrentVersion",
                    {L"ProgramFilesDir", L"ProgramFilesDir (x86)", L"ProgramW6432Dir", L"CommonFilesDir",
                     L"CommonFilesDir (x86)", L"CommonW6432Dir"});
        HKEY live = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers", 0,
                            KEY_READ, &live) == ERROR_SUCCESS) {
            HKEY dst = create(sw, L"Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers");
            copied += copy_tree(live, dst);
            ::RegCloseKey(dst);
            ::RegCloseKey(live);
        }
        ::RegCloseKey(sw);
    }
    {
        HKEY sys = load(system_file, KEY_ALL_ACCESS);
        HKEY select = create(sys, L"Select");
        const DWORD one = 1;
        ::RegSetValueExW(select, L"Current", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
        ::RegCloseKey(select);
        HKEY live = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0,
                            KEY_READ, &live) == ERROR_SUCCESS) {
            HKEY dst = create(sys, L"ControlSet001\\Control\\Session Manager\\Environment");
            copied += copy_tree(live, dst);
            ::RegCloseKey(dst);
            ::RegCloseKey(live);
        }
        // The display language settings an image's texts are chosen by.
        copy_values(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Nls\\Language", sys,
                    L"ControlSet001\\Control\\Nls\\Language", {L"InstallLanguage", L"Default"});
        copy_values(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\MUI\\Settings", sys,
                    L"ControlSet001\\Control\\MUI\\Settings", {L"PreferredUILanguages"});
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog", 0, KEY_READ, &live) ==
            ERROR_SUCCESS) {
            HKEY dst = create(sys, L"ControlSet001\\Services\\EventLog");
            copied += copy_tree(live, dst);
            ::RegCloseKey(dst);
            ::RegCloseKey(live);
        }
        ::RegCloseKey(sys);
    }
    {
        HKEY st = load(stress_file, KEY_ALL_ACCESS);
        HKEY many = create(st, L"many");
        for (int i = 0; i < 6000; ++i) {
            wchar_t name[16];
            std::swprintf(name, 16, L"k%05d", (i * 7919) % 6000);  // created out of order
            HKEY k = create(many, name);
            ::RegCloseKey(k);
        }
        ::RegCloseKey(many);
        HKEY v = create(st, L"values\\Ünïcödé ключ");
        for (DWORD size : {0u, 1u, 3u, 4u, 5u, 100u, 16343u, 16344u, 16345u, 40000u, 100000u}) {
            std::vector<BYTE> data(size);
            for (DWORD i = 0; i < size; ++i) data[i] = static_cast<BYTE>((i * 31 + size) & 0xFF);
            wchar_t name[32];
            std::swprintf(name, 32, L"binary %lu", size);
            ::RegSetValueExW(v, name, 0, REG_BINARY, data.data(), size);
        }
        const wchar_t sz[] = L"plain text";
        ::RegSetValueExW(v, L"", 0, REG_SZ, reinterpret_cast<const BYTE*>(sz), sizeof(sz));
        const wchar_t ex[] = L"%SystemRoot%\\x.dll";
        ::RegSetValueExW(v, L"expand", 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE*>(ex), sizeof(ex));
        const wchar_t multi[] = L"a\0bb\0été\0";
        ::RegSetValueExW(v, L"multi", 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(multi), sizeof(multi));
        const DWORD dw = 0xDEADBEEF;
        ::RegSetValueExW(v, L"värde €", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dw), sizeof(dw));
        const unsigned long long qw = 0x0123456789ABCDEFull;
        ::RegSetValueExW(v, L"qword", 0, REG_QWORD, reinterpret_cast<const BYTE*>(&qw), sizeof(qw));
        ::RegCloseKey(v);
        ::RegCloseKey(st);
    }
    std::printf("built 3 hives in %s; %zu keys copied from the live registry\n", dir.string().c_str(), copied);

    // ---- every key and value, Windows' reading against evtxlib's
    int failures = 0;
    // RegLoadAppKey wants the file to itself, so evtxlib reads a copy in memory.
    const auto slurp = [](const std::filesystem::path& file) {
        std::vector<std::uint8_t> bytes(static_cast<std::size_t>(std::filesystem::file_size(file)));
        std::FILE* fp = _wfopen(file.c_str(), L"rb");
        if (fp != nullptr) {
            std::fread(bytes.data(), 1, bytes.size(), fp);
            std::fclose(fp);
        }
        return bytes;
    };
    std::vector<std::uint8_t> software_bytes, system_bytes;
    for (const auto& file : {software_file, system_file, stress_file}) {
        std::vector<std::uint8_t> bytes = slurp(file);
        evtx::registry_hive hive;
        hive.adopt(bytes);
        HKEY win = load(file, KEY_READ);
        counts c;
        compare(win, hive.root(), file.filename().string(), c);
        ::RegCloseKey(win);
        std::printf("%-12s %6zu keys, %6zu values: %zu mismatches%s\n", file.filename().string().c_str(), c.keys,
                    c.values, c.mismatches, hive.dirty() ? " (hive marked dirty)" : "");
        failures += c.mismatches != 0;
        if (file == software_file) software_bytes = std::move(bytes);
        if (file == system_file) system_bytes = std::move(bytes);
    }

    // ---- the provider catalog: from the hives, and from the live registry
    evtx::message_catalog live, offline;
    live.load_from_registry();
    evtx::registry_hive sw, sys;
    sw.adopt(software_bytes);
    sys.adopt(system_bytes);
    offline.load_from_hives(sw, &sys);
    const auto& a = live.providers();
    const auto& b = offline.providers();
    std::size_t same = 0, shown = 0;
    for (std::size_t i = 0; i < std::min(a.size(), b.size()); ++i) {
        const bool eq = a[i].name == b[i].name && a[i].guid == b[i].guid && a[i].channel == b[i].channel &&
                        a[i].classic == b[i].classic && lower(a[i].message_file) == lower(b[i].message_file) &&
                        lower(a[i].parameter_file) == lower(b[i].parameter_file) &&
                        lower(a[i].resource_file) == lower(b[i].resource_file);
        same += eq;
        if (!eq && shown++ < 5)
            std::printf("  PROVIDER %zu: live '%s' %s | hives '%s' %s\n", i, a[i].name.c_str(), a[i].message_file.c_str(),
                        b[i].name.c_str(), b[i].message_file.c_str());
    }
    std::printf("providers: live registry %zu, hives %zu, identical %zu\n", a.size(), b.size(), same);
    failures += !(a.size() == b.size() && same == a.size());
    return failures;
}
