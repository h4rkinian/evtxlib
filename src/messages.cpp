// SPDX-License-Identifier: MIT
#include "evtx/messages.hpp"
#include "evtx/unicode.hpp"
#include "evtx/value.hpp"
#include "evtx/pe.hpp"
#include "evtx/registry.hpp"
#include "evtx/wevt.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <mutex>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#endif

namespace evtx {
namespace {

/// Whether the OS loader is there to fall back on when no resource library
/// is set. Without either, nothing is looked up, so no miss is cached.
#ifdef _WIN32
constexpr bool is_windows = true;
#else
constexpr bool is_windows = false;
#endif

/// The id FORMAT_MESSAGE_FROM_SYSTEM looks up for `code`: an HRESULT of
/// facility Win32 (0x8007xxxx) as its Win32 error number.
std::uint32_t system_message_id(std::uint32_t code) {
    return (code & 0xFFFF0000u) == 0x80070000u ? (code & 0xFFFFu) : code;
}

// ------------------------------------------------------------ string helpers

std::string to_lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

/// Normalise a GUID to "{xxxxxxxx-....}" in lower case so registry keys and
/// values decoded out of a record compare equal.
std::string normalise_guid(std::string_view s) {
    std::string g = to_lower(s);
    if (!g.empty() && g.front() != '{') g.insert(g.begin(), '{');
    if (!g.empty() && g.back() != '}') g.push_back('}');
    return g;
}

bool looks_like_guid(std::string_view s) {
    const std::size_t n = s.size();
    return (n == 36 || n == 38) && s.find('-') != std::string_view::npos;
}

std::string trim(std::string_view s) {
    std::size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return std::string(s.substr(b, e - b));
}

using environment = std::vector<std::pair<std::string, std::string>>;  // lower-case name, value

/// %NAME% expansion against a given environment, as ExpandEnvironmentStrings
/// does it: one pass, names without regard to case, an unknown %NAME% left
/// as it is.
std::string expand_vars(std::string_view s, const environment& env) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size();) {
        if (s[i] == '%') {
            const auto close = s.find('%', i + 1);
            if (close != std::string_view::npos && close > i + 1) {
                const std::string name = to_lower(s.substr(i + 1, close - i - 1));
                const auto it = std::find_if(env.begin(), env.end(), [&](const auto& e) { return e.first == name; });
                if (it != env.end()) out += it->second;
                else out += s.substr(i, close - i + 1);
                i = close + 1;
                continue;
            }
        }
        out.push_back(s[i++]);
    }
    return out;
}

/// A string value of a hive key the way the live loader reads one: REG_SZ,
/// REG_EXPAND_SZ, or REG_MULTI_SZ with its strings kept NUL-separated.
std::optional<std::string> hive_string(const registry_hive::key& k, const char* name) {
    const auto v = k.value(name);
    if (!v) return std::nullopt;
    if (v->type == kRegMultiSz) {
        std::string joined;
        for (const std::string& part : v->as_strings()) {
            if (!joined.empty()) joined.push_back('\0');
            joined += part;
        }
        return joined;
    }
    return v->as_string();
}

std::optional<std::string> hive_string(const std::optional<registry_hive::key>& k, const char* name) {
    return k ? hive_string(*k, name) : std::nullopt;
}

/// A message/parameter file value can list several binaries separated by ';'.
std::vector<std::string> split_paths(std::string_view s) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= s.size()) {
        const std::size_t sep = s.find(';', start);
        const std::string piece = trim(s.substr(start, sep == std::string_view::npos ? sep : sep - start));
        if (!piece.empty()) out.push_back(piece);
        if (sep == std::string_view::npos) break;
        start = sep + 1;
    }
    return out;
}

// ------------------------------------------------------- cache file encoding

std::string escape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\t': out += "\\t";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            default:   out.push_back(c);
        }
    }
    return out;
}

std::string unescape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\' || i + 1 >= s.size()) { out.push_back(s[i]); continue; }
        switch (s[++i]) {
            case '\\': out.push_back('\\'); break;
            case 't':  out.push_back('\t'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            default:   out.push_back(s[i]);
        }
    }
    return out;
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    for (;;) {
        const std::size_t t = line.find('\t', start);
        if (t == std::string::npos) { parts.push_back(line.substr(start)); break; }
        parts.push_back(line.substr(start, t - start));
        start = t + 1;
    }
    return parts;
}

// ------------------------------------------------------------- win32 backend

#ifdef _WIN32

std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                        nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                          out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring widen(std::string_view s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string expand_env(const std::wstring& raw) {
    if (raw.empty()) return {};
    wchar_t buf[2048];
    const DWORD n = ::ExpandEnvironmentStringsW(raw.c_str(), buf, static_cast<DWORD>(std::size(buf)));
    if (n == 0 || n > std::size(buf)) return narrow(raw);
    return narrow(std::wstring(buf, n > 0 ? n - 1 : 0));
}

std::optional<std::wstring> read_string_value(HKEY key, const wchar_t* name) {
    DWORD type = 0, bytes = 0;
    if (::RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS) return std::nullopt;
    if (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_MULTI_SZ) return std::nullopt;
    std::wstring out(bytes / sizeof(wchar_t) + 1, L'\0');
    if (::RegQueryValueExW(key, name, nullptr, &type,
                           reinterpret_cast<LPBYTE>(out.data()), &bytes) != ERROR_SUCCESS)
        return std::nullopt;
    out.resize(bytes / sizeof(wchar_t));
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

/// Loaded-module cache. A single provider's parameter table is hit once per
/// record, so reloading the binary every time would dominate the cost.
class module_cache {
public:
    ~module_cache() {
        for (auto& [path, handle] : handles_)
            if (handle != nullptr) ::FreeLibrary(static_cast<HMODULE>(handle));
    }

    HMODULE get(const std::string& path) {
        if (const auto it = handles_.find(path); it != handles_.end())
            return static_cast<HMODULE>(it->second);

        // AS_DATAFILE | AS_IMAGE_RESOURCE maps the binary for resources only,
        // runs no code from it, and still goes through MUI redirection, so a
        // localised .mui beside the binary is picked up automatically.
        HMODULE h = ::LoadLibraryExW(widen(path).c_str(), nullptr,
                                     LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        handles_.emplace(path, h);
        return h;
    }

private:
    std::unordered_map<std::string, void*> handles_;
};

module_cache& modules() {
    static module_cache cache;
    return cache;
}

/// Guards the module cache. It is process-wide shared state, and per-chunk
/// threading is planned, so the race is closed here rather than later.
std::mutex& modules_mutex() {
    static std::mutex m;
    return m;
}

std::optional<std::string> lookup_live(const std::string& binaries, std::uint32_t id) {
    for (const std::string& path : split_paths(binaries)) {
        HMODULE h = nullptr;
        {
            const std::lock_guard<std::mutex> guard(modules_mutex());
            h = modules().get(path);
        }
        if (h == nullptr) continue;

        LPWSTR buffer = nullptr;
        // IGNORE_INSERTS keeps %1 / %2 placeholders intact; the record's own
        // values are substituted later, by us.
        const DWORD n = ::FormatMessageW(
            FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS |
                FORMAT_MESSAGE_ALLOCATE_BUFFER,
            h, id, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
        if (n == 0 || buffer == nullptr) continue;

        std::string out = narrow(std::wstring(buffer, n));
        ::LocalFree(buffer);
        return trim(out);
    }
    return std::nullopt;
}

/// Text for an NTSTATUS from ntdll's message table.
///
/// ntdll is already mapped in every process, so its base is taken rather than
/// mapping it again. Its message for id 0 is literally "STATUS_SUCCESS",
/// which is where that rendering comes from.
std::optional<std::string> lookup_ntstatus(std::uint32_t code) {
    static HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) return std::nullopt;

    LPWSTR buffer = nullptr;
    const DWORD n = ::FormatMessageW(
        FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS |
            FORMAT_MESSAGE_ALLOCATE_BUFFER,
        ntdll, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    if (n == 0 || buffer == nullptr) return std::nullopt;

    std::string out = narrow(std::wstring(buffer, n));
    ::LocalFree(buffer);
    return trim(out);
}

/// Text for a Win32 error or HRESULT from the system message table.
std::optional<std::string> lookup_system_status(std::uint32_t code) {
    LPWSTR buffer = nullptr;
    const DWORD n = ::FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS |
            FORMAT_MESSAGE_ALLOCATE_BUFFER,
        nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    if (n == 0 || buffer == nullptr) return std::nullopt;

    std::string out = narrow(std::wstring(buffer, n));
    ::LocalFree(buffer);
    return trim(out);
}

#endif // _WIN32

} // namespace

// ---------------------------------------------------------------- catalog

void message_catalog::index(std::size_t position) {
    const provider_info& p = providers_[position];
    if (!p.name.empty()) by_name_.emplace(to_lower(p.name), position);
    if (!p.guid.empty()) by_guid_.emplace(p.guid, position);
}

std::size_t message_catalog::load_from_registry() {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    prepared_.clear();
#ifndef _WIN32
    return 0;
#else
    const std::size_t before = providers_.size();

    // Modern (ETW) providers.
    HKEY publishers = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers",
                        0, KEY_READ, &publishers) == ERROR_SUCCESS) {
        wchar_t name[512];
        for (DWORD i = 0;; ++i) {
            DWORD len = static_cast<DWORD>(std::size(name));
            if (::RegEnumKeyExW(publishers, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                break;

            HKEY key = nullptr;
            if (::RegOpenKeyExW(publishers, name, 0, KEY_READ, &key) != ERROR_SUCCESS) continue;

            provider_info p{};
            p.guid = normalise_guid(narrow(name));
            if (const auto v = read_string_value(key, L"")) p.name = narrow(*v);
            if (const auto v = read_string_value(key, L"MessageFileName")) p.message_file = expand_env(*v);
            if (const auto v = read_string_value(key, L"ParameterFileName")) p.parameter_file = expand_env(*v);
            if (const auto v = read_string_value(key, L"ResourceFileName")) p.resource_file = expand_env(*v);
            // Providers commonly keep the manifest in the same binary as the
            // strings and register only MessageFileName.
            if (p.resource_file.empty()) p.resource_file = p.message_file;
            // Providers commonly keep both tables in one binary and register
            // only MessageFileName; fall back to it for %%N lookups.
            if (p.parameter_file.empty()) p.parameter_file = p.message_file;
            ::RegCloseKey(key);

            if (p.name.empty() && p.message_file.empty()) continue;
            providers_.push_back(std::move(p));
            index(providers_.size() - 1);
        }
        ::RegCloseKey(publishers);
    }

    // Classic (EventLog) providers, grouped by channel.
    HKEY eventlog = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                        L"SYSTEM\\CurrentControlSet\\Services\\EventLog",
                        0, KEY_READ, &eventlog) == ERROR_SUCCESS) {
        wchar_t channel[256];
        for (DWORD c = 0;; ++c) {
            DWORD clen = static_cast<DWORD>(std::size(channel));
            if (::RegEnumKeyExW(eventlog, c, channel, &clen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                break;

            HKEY channel_key = nullptr;
            if (::RegOpenKeyExW(eventlog, channel, 0, KEY_READ, &channel_key) != ERROR_SUCCESS) continue;

            wchar_t source[256];
            for (DWORD s = 0;; ++s) {
                DWORD slen = static_cast<DWORD>(std::size(source));
                if (::RegEnumKeyExW(channel_key, s, source, &slen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;

                HKEY key = nullptr;
                if (::RegOpenKeyExW(channel_key, source, 0, KEY_READ, &key) != ERROR_SUCCESS) continue;

                provider_info p{};
                p.name = narrow(source);
                p.channel = narrow(channel);
                p.classic = true;
                if (const auto v = read_string_value(key, L"EventMessageFile")) p.message_file = expand_env(*v);
                if (const auto v = read_string_value(key, L"ParameterMessageFile")) p.parameter_file = expand_env(*v);
                if (p.parameter_file.empty()) p.parameter_file = p.message_file;
                ::RegCloseKey(key);

                if (p.message_file.empty()) continue;
                // A modern provider of the same name wins: it is the one the
                // record's own Provider/@Guid will match.
                if (by_name_.count(to_lower(p.name)) != 0) continue;
                providers_.push_back(std::move(p));
                index(providers_.size() - 1);
            }
            ::RegCloseKey(channel_key);
        }
        ::RegCloseKey(eventlog);
    }

    return providers_.size() - before;
#endif
}

std::size_t message_catalog::load_from_hives(const registry_hive& software, const registry_hive* system) {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    prepared_.clear();
    const std::size_t before = providers_.size();
    const registry_hive::key sw = software.root();

    // The machine's environment, as its processes see it.
    environment env;
    const auto define = [&env](std::string name, const std::optional<std::string>& v) {
        if (!v || v->empty()) return;
        name = to_lower(name);
        for (const auto& e : env)
            if (e.first == name) return;  // the first definition wins
        env.emplace_back(std::move(name), *v);
    };
    const auto nt = sw.find("Microsoft\\Windows NT\\CurrentVersion");
    const auto system_root = hive_string(nt, "SystemRoot");
    define("SystemRoot", system_root);
    define("windir", system_root);
    if (system_root && system_root->size() >= 2 && (*system_root)[1] == ':') define("SystemDrive", system_root->substr(0, 2));
    const auto profiles = nt ? nt->subkey("ProfileList") : std::nullopt;
    define("ProgramData", hive_string(profiles, "ProgramData"));
    define("ALLUSERSPROFILE", hive_string(profiles, "ProgramData"));
    define("PUBLIC", hive_string(profiles, "Public"));
    const auto cv = sw.find("Microsoft\\Windows\\CurrentVersion");
    define("ProgramFiles", hive_string(cv, "ProgramFilesDir"));
    define("ProgramFiles(x86)", hive_string(cv, "ProgramFilesDir (x86)"));
    define("ProgramW6432", hive_string(cv, "ProgramW6432Dir"));
    define("CommonProgramFiles", hive_string(cv, "CommonFilesDir"));
    define("CommonProgramFiles(x86)", hive_string(cv, "CommonFilesDir (x86)"));
    define("CommonProgramW6432", hive_string(cv, "CommonW6432Dir"));

    std::optional<registry_hive::key> control_set;
    if (system != nullptr) {
        const registry_hive::key sys = system->root();
        std::uint32_t current = 1;
        if (const auto select = sys.subkey("Select"))
            if (const auto v = select->value("Current"); v && v->as_dword()) current = *v->as_dword();
        char name[32];
        std::snprintf(name, sizeof(name), "ControlSet%03u", current);
        control_set = sys.subkey(name);
        if (control_set)
            if (const auto e = control_set->find("Control\\Session Manager\\Environment"))
                for (const std::string& n : e->value_names()) define(n, hive_string(*e, n.c_str()));
    }
    // Values refer to one another (ProgramData is "%SystemDrive%\ProgramData");
    // a process holds them expanded.
    for (int round = 0; round < 4; ++round)
        for (auto& entry : env) entry.second = expand_vars(entry.second, env);
    const auto expand = [&env](const std::optional<std::string>& v) {
        return v ? expand_vars(*v, env) : std::string{};
    };

    // Modern (ETW) providers -- the same rules as load_from_registry().
    if (const auto publishers = sw.find("Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers")) {
        for (const registry_hive::key& k : publishers->subkeys()) {
            provider_info p{};
            p.guid = normalise_guid(k.name());
            if (const auto v = hive_string(k, "")) p.name = *v;
            p.message_file = expand(hive_string(k, "MessageFileName"));
            p.parameter_file = expand(hive_string(k, "ParameterFileName"));
            p.resource_file = expand(hive_string(k, "ResourceFileName"));
            if (p.resource_file.empty()) p.resource_file = p.message_file;
            if (p.parameter_file.empty()) p.parameter_file = p.message_file;
            if (p.name.empty() && p.message_file.empty()) continue;
            providers_.push_back(std::move(p));
            index(providers_.size() - 1);
        }
    }

    // Classic (EventLog) providers, grouped by channel.
    if (control_set) {
        if (const auto eventlog = control_set->find("Services\\EventLog")) {
            for (const registry_hive::key& channel : eventlog->subkeys()) {
                const std::string channel_name = channel.name();
                for (const registry_hive::key& source : channel.subkeys()) {
                    provider_info p{};
                    p.name = source.name();
                    p.channel = channel_name;
                    p.classic = true;
                    p.message_file = expand(hive_string(source, "EventMessageFile"));
                    p.parameter_file = expand(hive_string(source, "ParameterMessageFile"));
                    if (p.parameter_file.empty()) p.parameter_file = p.message_file;
                    if (p.message_file.empty()) continue;
                    if (by_name_.count(to_lower(p.name)) != 0) continue;
                    providers_.push_back(std::move(p));
                    index(providers_.size() - 1);
                }
            }
        }
    }
    return providers_.size() - before;
}

provider_info* message_catalog::find(std::string_view name_or_guid) {
    return const_cast<provider_info*>(static_cast<const message_catalog*>(this)->find(name_or_guid));
}

const provider_info* message_catalog::find(std::string_view name_or_guid) const {
    if (name_or_guid.empty()) return nullptr;

    if (looks_like_guid(name_or_guid)) {
        if (const auto it = by_guid_.find(normalise_guid(name_or_guid)); it != by_guid_.end())
            return &providers_[it->second];
    }
    if (const auto it = by_name_.find(to_lower(name_or_guid)); it != by_name_.end())
        return &providers_[it->second];
    return nullptr;
}

std::optional<std::string> message_catalog::message(provider_info& p, std::uint32_t id,
                                                    bool from_parameter_file) {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    auto& cache = from_parameter_file ? p.parameters : p.messages;
    if (const auto it = cache.find(id); it != cache.end()) {
        if (it->second.empty()) return std::nullopt;  // negative cache
        return it->second;
    }

    const std::string& binaries = from_parameter_file ? p.parameter_file : p.message_file;
    if (binaries.empty()) return std::nullopt;

    if (allow_live_) {
        std::optional<std::string> text;
        if (resources_) {
            for (const std::string& path : split_paths(binaries))
                if ((text = resources_->message(path, id))) break;
        }
#ifdef _WIN32
        else {
            text = lookup_live(binaries, id);
        }
#endif
        if (text) {
            cache.emplace(id, *text);
            return text;
        }
        if (resources_ != nullptr || is_windows) cache.emplace(id, std::string{});  // remember the miss
    }
    ++misses_;
    return std::nullopt;
}

message_catalog message_catalog::clone() const {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    message_catalog out;
    out.providers_         = providers_;   // index maps stay valid: same order
    out.by_name_           = by_name_;
    out.by_guid_           = by_guid_;
    out.ntstatus_messages_ = ntstatus_messages_;
    out.system_messages_   = system_messages_;
    out.allow_live_        = allow_live_;
    out.resources_         = resources_;
    out.wevt_loaded_       = wevt_loaded_;
    return out;  // fresh, unlocked mutex from the member initializer
}

namespace {

/// Merge a string cache, letting a resolved string replace a cached miss.
void merge_strings(std::unordered_map<std::uint32_t, std::string>& into,
                   const std::unordered_map<std::uint32_t, std::string>& from) {
    for (const auto& [id, text] : from) {
        auto [it, inserted] = into.emplace(id, text);
        if (!inserted && it->second.empty() && !text.empty()) it->second = text;
    }
}

} // namespace

void message_catalog::merge_from(const message_catalog& other) {
    if (&other == this) return;
    // Lock both, always in the same order, so two merges in opposite
    // directions cannot deadlock.
    std::recursive_mutex& a = (this < &other) ? lock() : other.lock();
    std::recursive_mutex& b = (this < &other) ? other.lock() : lock();
    const std::lock_guard<std::recursive_mutex> first(a);
    const std::lock_guard<std::recursive_mutex> second(b);
    prepared_.clear();

    for (const provider_info& theirs : other.providers_) {
        provider_info* mine = find(theirs.guid.empty() ? theirs.name : theirs.guid);
        if (mine == nullptr && !theirs.name.empty()) mine = find(theirs.name);
        if (mine == nullptr) {
            providers_.push_back(theirs);
            index(providers_.size() - 1);
            continue;
        }

        merge_strings(mine->messages, theirs.messages);
        merge_strings(mine->parameters, theirs.parameters);
        for (const auto& [key, id] : theirs.event_messages) mine->event_messages.emplace(key, id);
        for (const auto& [key, items] : theirs.event_items) mine->event_items.emplace(key, items);
        for (const auto& [offset, map] : theirs.value_maps) mine->value_maps.emplace(offset, map);
        mine->wevt_loaded = mine->wevt_loaded || theirs.wevt_loaded;
    }

    merge_strings(ntstatus_messages_, other.ntstatus_messages_);
    merge_strings(system_messages_, other.system_messages_);
    misses_ += other.misses_;
    wevt_loaded_ = std::max(wevt_loaded_, other.wevt_loaded_);
}

std::optional<std::uint32_t> message_catalog::event_message_identifier(provider_info& p,
                                                                       std::uint16_t identifier,
                                                                       std::uint8_t version) {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    const auto lookup = [&p](std::uint16_t id, std::uint8_t ver) -> std::optional<std::uint32_t> {
        if (const auto it = p.event_messages.find(wevt_event_key(id, ver)); it != p.event_messages.end())
            return it->second;
        // A provider may define only some versions of an event, and a catalog
        // built on another build of the provider may hold a different one.
        // Any version of the right event beats nothing.
        for (const auto& [key, message_id] : p.event_messages)
            if (static_cast<std::uint16_t>(key >> 8) == id) return message_id;
        return std::nullopt;
    };

    if (auto hit = lookup(identifier, version)) return hit;
    if (p.wevt_loaded) return std::nullopt;

    // One attempt per provider, whether or not it yields anything, so a
    // provider whose binary is missing is not re-opened for every record.
    p.wevt_loaded = true;
    if (!allow_live_ || p.resource_file.empty()) return std::nullopt;

    for (const std::string& path : split_paths(p.resource_file)) {
        const std::vector<std::uint8_t> resource =
            resources_ ? resources_->wevt_template(path) : read_wevt_template_resource(path);
        if (resource.empty()) continue;

        for (const wevt_provider& manifest_provider : parse_wevt_template(resource)) {
            // One manifest can describe several providers. Take the one whose
            // GUID matches; when this entry has no GUID to match against (a
            // classic source), take them all.
            if (!p.guid.empty() && !manifest_provider.guid.empty() &&
                manifest_provider.guid != p.guid)
                continue;

            for (const wevt_event& e : manifest_provider.events) {
                const std::uint32_t key = wevt_event_key(e.identifier, e.version);
                if (e.message_identifier != 0) p.event_messages.emplace(key, e.message_identifier);

                if (e.items.empty()) continue;
                p.event_items.emplace(key, e.items);

                for (const wevt_template_item& item : e.items) {
                    if (item.map_offset == 0 || p.value_maps.count(item.map_offset) != 0) continue;
                    if (const wevt_value_map* m = manifest_provider.map_at(item.map_offset); m != nullptr) {
                        auto& cached = p.value_maps[item.map_offset];
                        cached.is_bitmap = m->is_bitmap;
                        // m->entries is in manifest declaration order; keep it.
                        for (const auto& [v, message_id] : m->entries)
                            cached.entries.emplace_back(v, message_id);
                    }
                }
            }
        }
        if (!p.event_messages.empty()) break;
    }

    if (!p.event_messages.empty()) ++wevt_loaded_;
    return lookup(identifier, version);
}

namespace {

/// Parse a value the record carries, accepting either decimal or the `0x...`
/// form the EVTX value decoder produces for hex and size types.
std::optional<std::uint64_t> parse_numeric(std::string_view text) {
    if (text.empty()) return std::nullopt;

    int base = 10;
    std::size_t i = 0;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        i = 2;
        if (i >= text.size()) return std::nullopt;
    }

    std::uint64_t value = 0;
    for (; i < text.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        int digit = -1;
        if (std::isdigit(c)) digit = c - '0';
        else if (base == 16 && c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (base == 16 && c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        if (digit < 0) return std::nullopt;
        if (value > (0xFFFFFFFFFFFFFFFFull - static_cast<std::uint64_t>(digit)) / static_cast<std::uint64_t>(base))
            return std::nullopt;
        value = value * static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(digit);
    }
    return value;
}

/// `win:Pointer`, as a template item's input type.
constexpr std::uint8_t kPointerInType = 0x10;

/// Unpadded hex, matching Windows: `0x1`, not `0x00000001`.
///
/// The digit case follows the item's *input* type, not its width. Hex output
/// is upper case -- `win:HexInt32` on `Microsoft-Windows-Kernel-General` event
/// 11 (`0xC00000A2`) and `Microsoft-Windows-WindowsUpdateClient` event 20
/// (`0x80073D02`), `win:HexInt64` on Sysmon event 1's `LogonId` (`0x2CD9FF`)
/// -- except for a value declared `win:Pointer`, which renders lower case:
/// `Parsec Virtual Display Driver` event 1 (`0xfffffe3c82409668`).
std::string format_hex(std::uint64_t value, bool upper) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), upper ? "0x%llX" : "0x%llx",
                  static_cast<unsigned long long>(value));
    return buf;
}

/// A FILETIME value decodes to an ISO-8601 timestamp with 7 fractional digits
/// (100 ns, the unit FILETIME actually has). Windows renders an xs:dateTime
/// item with 9 (nanoseconds), zero-padded. Widen rather than recompute, so no
/// precision is invented beyond the two trailing zeroes Windows itself adds.
std::optional<std::string> widen_fraction(std::string_view iso) {
    const std::size_t dot = iso.find('.');
    if (dot == std::string_view::npos || iso.back() != 'Z') return std::nullopt;
    if (iso.size() - dot - 2 != 7) return std::nullopt;  // digits between '.' and 'Z'
    std::string out(iso.substr(0, iso.size() - 1));
    out += "00Z";
    return out;
}

/// An event's template items: those of the exact version, or failing that of
/// any version of the same event.
const std::vector<wevt_template_item>* event_items(const provider_info& p, std::uint16_t id,
                                                   std::uint8_t version) {
    if (const auto it = p.event_items.find(wevt_event_key(id, version)); it != p.event_items.end())
        return &it->second;
    for (const auto& [key, items] : p.event_items)
        if (static_cast<std::uint16_t>(key >> 8) == id) return &items;
    return nullptr;
}

} // namespace

std::optional<std::string> message_catalog::status_message(std::uint32_t code, bool from_ntdll) {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    auto& cache = from_ntdll ? ntstatus_messages_ : system_messages_;
    if (const auto it = cache.find(code); it != cache.end()) {
        if (it->second.empty()) return std::nullopt;  // negative cache
        return it->second;
    }

    if (allow_live_) {
        std::optional<std::string> text;
        if (resources_) {
            // FORMAT_MESSAGE_FROM_SYSTEM reads kernelbase.dll's message table
            // (checked across all of it by tests/pe_check.cpp), unwrapping an
            // HRESULT_FROM_WIN32 code first: 0x80070005 is error 5's text,
            // not the table's own entry for 0x80070005. NTSTATUS texts are
            // ntdll's.
            if (from_ntdll) text = resources_->message("ntdll.dll", code);
            else text = resources_->message("kernelbase.dll", system_message_id(code));
        }
#ifdef _WIN32
        else {
            text = from_ntdll ? lookup_ntstatus(code) : lookup_system_status(code);
        }
#endif
        if (text) {
            cache.emplace(code, *text);
            return text;
        }
        if (resources_ != nullptr || is_windows) cache.emplace(code, std::string{});
    }
    return std::nullopt;
}

std::optional<std::string> message_catalog::render_insert(provider_info& p, std::uint16_t identifier,
                                                          std::uint8_t version,
                                                          std::size_t insert_index,
                                                          std::string_view raw_value) {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    if (insert_index == 0 || raw_value.empty()) return std::nullopt;

    // Ensure the resource has been read, so the template items are present.
    (void)event_message_identifier(p, identifier, version);

    const std::vector<wevt_template_item>* items = event_items(p, identifier, version);
    if (items == nullptr || insert_index > items->size()) return std::nullopt;

    return render_item(p, (*items)[insert_index - 1], raw_value);
}

std::optional<std::string> message_catalog::render_prepared_insert(provider_info& p, prepared_message& m,
                                                                   std::uint16_t identifier,
                                                                   std::uint8_t version,
                                                                   std::size_t insert_index,
                                                                   std::string_view raw_value) {
    if (insert_index == 0 || raw_value.empty()) return std::nullopt;
    if (!m.items_resolved) {
        // What render_insert does for every insert, done once: make sure the
        // provider's manifest has been read, then find the event's items.
        // Once read, a provider's items do not change until something clears
        // this cache.
        (void)event_message_identifier(p, identifier, version);
        if (const std::vector<wevt_template_item>* items = event_items(p, identifier, version)) {
            m.items = *items;
            m.has_items = true;
        }
        m.items_resolved = true;
    }
    if (!m.has_items || insert_index > m.items.size()) return std::nullopt;
    return render_item(p, m.items[insert_index - 1], raw_value);
}

std::optional<std::string> message_catalog::render_item(provider_info& p, const wevt_template_item& item,
                                                        std::string_view raw_value) {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    const std::optional<std::uint64_t> numeric = parse_numeric(raw_value);

    // A map wins over type formatting: it replaces the value with text.
    if (item.map_offset != 0 && numeric && *numeric <= 0xFFFFFFFFull) {
        const auto map_it = p.value_maps.find(item.map_offset);
        if (map_it != p.value_maps.end()) {
            const auto value = static_cast<std::uint32_t>(*numeric);
            const auto& map = map_it->second;

            if (!map.is_bitmap) {
                if (const std::uint32_t* message_id = map.find(value); message_id != nullptr) {
                    if (auto text = message(p, *message_id, false)) return text;
                }
            } else if (value != 0) {
                // A bit map names every entry whose bits are all set, joined
                // with '|', in the order the manifest declares the entries.
                // Bits with no entry are dropped silently. Each of those was
                // verified against TdhFormatProperty, the Windows API that
                // formats manifest maps:
                //
                //   0x15 over RmStatus  -> Running|StoppedOther|ErrorOnStop
                //   entries C,B,A, 0x7  -> C|B|A          (declaration order)
                //   0x41, 0x40 unmapped -> Running        (unmapped bit dropped)
                //
                // A zero mask, or one with only unmapped bits, makes the
                // formatter fail and the caller fall back to the raw value --
                // matching Event Viewer, which renders Kernel-Boot 153's
                // VsmPolicy of 0 as "0". That case falls through below.
                std::vector<std::string> names;
                for (const auto& [bits, message_id] : map.entries) {
                    if (bits == 0 || (value & bits) != bits) continue;
                    if (auto text = message(p, message_id, false)) names.push_back(*text);
                }
                if (!names.empty()) {
                    std::string out = names.front();
                    for (std::size_t i = 1; i < names.size(); ++i) {
                        out += '|';
                        out += names[i];
                    }
                    return out;
                }
            }
        }
    }

    switch (static_cast<wevt_out_type>(item.out_type)) {
        case wevt_out_type::hex_int8:
        case wevt_out_type::hex_int16:
        case wevt_out_type::hex_int32:
            if (!numeric) return std::nullopt;
            return format_hex(*numeric, /*upper=*/true);

        case wevt_out_type::hex_int64:
            if (!numeric) return std::nullopt;
            return format_hex(*numeric, /*upper=*/item.in_type != kPointerInType);

        case wevt_out_type::date_time:
            return widen_fraction(raw_value);

        case wevt_out_type::ntstatus:
            if (!numeric || *numeric > 0xFFFFFFFFull) return std::nullopt;
            return status_message(static_cast<std::uint32_t>(*numeric), /*from_ntdll=*/true);

        case wevt_out_type::win32_error:
        case wevt_out_type::hresult:
            if (!numeric || *numeric > 0xFFFFFFFFull) return std::nullopt;
            return status_message(static_cast<std::uint32_t>(*numeric), /*from_ntdll=*/false);

        default:
            return std::nullopt;
    }
}

std::size_t message_catalog::cached_string_count() const noexcept {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    std::size_t n = 0;
    for (const provider_info& p : providers_) {
        for (const auto& [id, text] : p.messages) if (!text.empty()) ++n;
        for (const auto& [id, text] : p.parameters) if (!text.empty()) ++n;
    }
    return n;
}

bool message_catalog::save(const std::filesystem::path& path) const {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;

    // Tab-separated, one record per line, backslash-escaped. This is a cache,
    // not an interchange format; the point is that it needs no parser.
    out << "# evtxlib message catalog v1\n"
           "# P<tab>name<tab>guid<tab>message_file<tab>parameter_file<tab>channel<tab>classic<tab>resource_file\n"
           "# M<tab>name<tab>id<tab>template     (message file)\n"
           "# Q<tab>name<tab>id<tab>template     (parameter file)\n"
           "# V<tab>name<tab>event_key<tab>message_id  (from WEVT_TEMPLATE)\n"
           "# T<tab>name<tab>event_key<tab>in:out:map,...  (one per template item)\n"
           "# W<tab>name<tab>map_offset<tab>v|b<tab>value:message_id,...  (value/bit map)\n"
           "# S<tab>n|w<tab>code<tab>text  (NTSTATUS from ntdll / Win32 from the system table)\n";

    // Status-code text belongs to the OS, not to any provider.
    for (const auto& [code, text] : ntstatus_messages_)
        if (!text.empty()) out << "S\tn\t" << code << '\t' << escape(text) << '\n';
    for (const auto& [code, text] : system_messages_)
        if (!text.empty()) out << "S\tw\t" << code << '\t' << escape(text) << '\n';

    for (const provider_info& p : providers_) {
        out << "P\t" << escape(p.name) << '\t' << escape(p.guid) << '\t'
            << escape(p.message_file) << '\t' << escape(p.parameter_file) << '\t'
            << escape(p.channel) << '\t' << (p.classic ? '1' : '0') << '\t'
            << escape(p.resource_file) << '\n';
        for (const auto& [key, message_id] : p.event_messages)
            out << "V\t" << escape(p.name) << '\t' << key << '\t' << message_id << '\n';

        // Item maps as a comma-separated list, one per template item in order.
        for (const auto& [key, items] : p.event_items) {
            out << "T\t" << escape(p.name) << '\t' << key << '\t';
            for (std::size_t i = 0; i < items.size(); ++i) {
                if (i != 0) out << ',';
                out << static_cast<unsigned>(items[i].in_type) << ':'
                    << static_cast<unsigned>(items[i].out_type) << ':' << items[i].map_offset;
            }
            out << '\n';
        }
        // Value maps as "value:message_id" pairs.
        for (const auto& [map_offset, map] : p.value_maps) {
            out << "W\t" << escape(p.name) << '\t' << map_offset << '\t'
                << (map.is_bitmap ? 'b' : 'v') << '\t';
            bool first_entry = true;
            for (const auto& [v, message_id] : map.entries) {
                if (!first_entry) out << ',';
                first_entry = false;
                out << v << ':' << message_id;
            }
            out << '\n';
        }

        for (const auto& [id, text] : p.messages)
            if (!text.empty()) out << "M\t" << escape(p.name) << '\t' << id << '\t' << escape(text) << '\n';
        for (const auto& [id, text] : p.parameters)
            if (!text.empty()) out << "Q\t" << escape(p.name) << '\t' << id << '\t' << escape(text) << '\n';
    }
    return out.good();
}

std::size_t message_catalog::load(const std::filesystem::path& path) {
    const std::lock_guard<std::recursive_mutex> guard(lock());
    prepared_.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) return 0;

    std::size_t added = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;

        const std::vector<std::string> f = split_tabs(line);
        if (f.size() < 4) continue;

        if (f[0] == "P" && f.size() >= 7) {
            provider_info p{};
            p.name           = unescape(f[1]);
            p.guid           = unescape(f[2]);
            p.message_file   = unescape(f[3]);
            p.parameter_file = unescape(f[4]);
            p.channel        = unescape(f[5]);
            p.classic        = (f[6] == "1");
            if (f.size() >= 8) p.resource_file = unescape(f[7]);
            if (find(p.name) != nullptr) continue;
            providers_.push_back(std::move(p));
            index(providers_.size() - 1);
            ++added;
        } else if (f[0] == "M" || f[0] == "Q") {
            provider_info* p = find(unescape(f[1]));
            if (p == nullptr) continue;
            const auto id = static_cast<std::uint32_t>(std::strtoul(f[2].c_str(), nullptr, 10));
            auto& cache = (f[0] == "Q") ? p->parameters : p->messages;
            cache[id] = unescape(f[3]);
        } else if (f[0] == "V") {
            provider_info* p = find(unescape(f[1]));
            if (p == nullptr) continue;
            const auto key = static_cast<std::uint32_t>(std::strtoul(f[2].c_str(), nullptr, 10));
            const auto message_id = static_cast<std::uint32_t>(std::strtoul(f[3].c_str(), nullptr, 10));
            p->event_messages[key] = message_id;
            // The catalog already carries the mapping, so there is no reason
            // to go hunting for the resource.
            p->wevt_loaded = true;
        } else if (f[0] == "T") {
            provider_info* p = find(unescape(f[1]));
            if (p == nullptr) continue;
            const auto key = static_cast<std::uint32_t>(std::strtoul(f[2].c_str(), nullptr, 10));
            std::vector<wevt_template_item> items;
            for (std::size_t start = 0; start <= f[3].size();) {
                const std::size_t comma = f[3].find(',', start);
                const std::string piece = f[3].substr(start, comma == std::string::npos ? comma : comma - start);
                if (!piece.empty()) {
                    wevt_template_item item{};
                    const char* cursor = piece.c_str();
                    item.in_type = static_cast<std::uint8_t>(std::strtoul(cursor, nullptr, 10));
                    if (const std::size_t a = piece.find(':'); a != std::string::npos) {
                        item.out_type = static_cast<std::uint8_t>(std::strtoul(cursor + a + 1, nullptr, 10));
                        if (const std::size_t b = piece.find(':', a + 1); b != std::string::npos)
                            item.map_offset = static_cast<std::uint32_t>(std::strtoul(cursor + b + 1, nullptr, 10));
                    }
                    items.push_back(item);
                }
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
            p->event_items[key] = std::move(items);
            p->wevt_loaded = true;
        } else if (f[0] == "S" && f.size() >= 4) {
            const auto code = static_cast<std::uint32_t>(std::strtoul(f[2].c_str(), nullptr, 10));
            auto& cache = (f[1] == "n") ? ntstatus_messages_ : system_messages_;
            cache[code] = unescape(f[3]);
        } else if (f[0] == "W" && f.size() >= 5) {
            provider_info* p = find(unescape(f[1]));
            if (p == nullptr) continue;
            const auto map_offset = static_cast<std::uint32_t>(std::strtoul(f[2].c_str(), nullptr, 10));
            auto& map = p->value_maps[map_offset];
            map.is_bitmap = (f[3] == "b");
            auto& table = map.entries;
            const std::string& pairs = f[4];
            for (std::size_t start = 0; start <= pairs.size();) {
                const std::size_t comma = pairs.find(',', start);
                const std::string piece = pairs.substr(start, comma == std::string::npos ? comma : comma - start);
                if (const std::size_t colon = piece.find(':'); colon != std::string::npos) {
                    const auto v = static_cast<std::uint32_t>(std::strtoul(piece.c_str(), nullptr, 10));
                    const auto message_id =
                        static_cast<std::uint32_t>(std::strtoul(piece.c_str() + colon + 1, nullptr, 10));
                    table.emplace_back(v, message_id);  // file order == declaration order
                }
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
            p->wevt_loaded = true;
        }
    }
    return added;
}

// -------------------------------------------------------------- expansion

std::string expand_parameter_refs(std::string_view text, message_catalog& catalog,
                                  provider_info& provider) {
    const std::lock_guard<std::recursive_mutex> guard(catalog.lock());
    const std::size_t first = text.find("%%");
    if (first == std::string_view::npos) return std::string(text);

    std::string out;
    out.reserve(text.size());
    out.append(text.substr(0, first));

    std::size_t i = first;
    while (i < text.size()) {
        if (text[i] != '%' || i + 2 >= text.size() || text[i + 1] != '%' ||
            std::isdigit(static_cast<unsigned char>(text[i + 2])) == 0) {
            out.push_back(text[i++]);
            continue;
        }

        std::size_t j = i + 2;
        std::uint64_t id = 0;
        while (j < text.size() && std::isdigit(static_cast<unsigned char>(text[j])) != 0) {
            id = id * 10 + static_cast<std::uint64_t>(text[j] - '0');
            if (id > 0xFFFFFFFFull) break;
            ++j;
        }

        if (id <= 0xFFFFFFFFull) {
            if (auto resolved = catalog.message(provider, static_cast<std::uint32_t>(id), true)) {
                out.append(*resolved);
                i = j;
                continue;
            }
        }
        // Unresolved: leave the reference exactly as written.
        out.append(text.substr(i, j - i));
        i = j;
    }
    return out;
}

namespace {

void expand_value(value& v, message_catalog& catalog, provider_info& provider, resolve_stats& stats) {
    if (auto* s = std::get_if<std::string>(&v.mutable_data()); s != nullptr) {
        if (s->find("%%") == std::string::npos) return;
        std::string expanded = expand_parameter_refs(*s, catalog, provider);
        if (expanded != *s) {
            *s = std::move(expanded);
            ++stats.parameters_expanded;
        } else {
            ++stats.parameters_unresolved;
        }
        return;
    }
    if (auto* arr = std::get_if<value::array>(&v.mutable_data()); arr != nullptr) {
        for (value& item : *arr) expand_value(item, catalog, provider, stats);
    }
}

void expand_node(dom_node& node, message_catalog& catalog, provider_info& provider, resolve_stats& stats) {
    if (node.has_text) expand_value(node.text, catalog, provider, stats);
    for (auto& [name, v] : node.attributes) expand_value(v, catalog, provider, stats);
    for (dom_node& child : node.children) expand_node(child, catalog, provider, stats);
}

const dom_node* system_section(const dom_node& root) {
    const dom_node* event = root.child("Event");
    return event != nullptr ? event->child("System") : nullptr;
}

std::string provider_key(const dom_node& root) {
    const dom_node* system = system_section(root);
    if (system == nullptr) return {};
    const dom_node* p = system->child("Provider");
    if (p == nullptr) return {};
    // Prefer the GUID: it identifies the provider exactly, while the name can
    // collide between a modern provider and a classic source.
    if (const value* guid = p->attribute("Guid"); guid != nullptr) {
        const std::string g = guid->to_string();
        if (!g.empty()) return g;
    }
    if (const value* name = p->attribute("Name"); name != nullptr) return name->to_string();
    return {};
}

} // namespace

resolve_stats resolve_parameters(dom_node& root, message_catalog& catalog) {
    const std::lock_guard<std::recursive_mutex> guard(catalog.lock());
    resolve_stats stats{};

    provider_info* provider = catalog.find(provider_key(root));
    if (provider == nullptr) {
        // Fall back to the name when the GUID is unknown to this catalog.
        const dom_node* system = system_section(root);
        if (system != nullptr) {
            if (const dom_node* p = system->child("Provider"); p != nullptr) {
                if (const value* name = p->attribute("Name"); name != nullptr)
                    provider = catalog.find(name->to_string());
            }
        }
    }
    if (provider == nullptr) return stats;

    stats.provider_known = true;
    expand_node(root, catalog, *provider, stats);
    return stats;
}

// ------------------------------------------------------- event messages

std::optional<std::string> format_event_message(const dom_node& root, message_catalog& catalog) {
    const std::lock_guard<std::recursive_mutex> guard(catalog.lock());
    const dom_node* system = system_section(root);
    if (system == nullptr) return std::nullopt;

    provider_info* provider = catalog.find(provider_key(root));
    if (provider == nullptr) {
        if (const dom_node* p = system->child("Provider"); p != nullptr)
            if (const value* name = p->attribute("Name"); name != nullptr)
                provider = catalog.find(name->to_string());
    }
    if (provider == nullptr || provider->message_file.empty()) return std::nullopt;

    const dom_node* id_node = system->child("EventID");
    if (id_node == nullptr || !id_node->has_text) return std::nullopt;

    std::uint32_t event_id = 0;
    try {
        event_id = static_cast<std::uint32_t>(std::stoul(id_node->text.to_string()));
    } catch (...) {
        return std::nullopt;
    }

    const auto event_identifier = static_cast<std::uint16_t>(event_id & 0xFFFFu);
    std::uint8_t version = 0;
    if (const dom_node* version_node = system->child("Version");
        version_node != nullptr && version_node->has_text) {
        try {
            version = static_cast<std::uint8_t>(std::stoul(version_node->text.to_string()));
        } catch (...) {
        }
    }

    // Classic events carry the high half of the message id in Qualifiers.
    std::uint32_t message_id = event_id;
    if (const value* qualifiers = id_node->attribute("Qualifiers"); qualifiers != nullptr) {
        try {
            const auto q = static_cast<std::uint32_t>(std::stoul(qualifiers->to_string()));
            message_id = (q << 16) | (event_id & 0xFFFFu);
        } catch (...) {
        }
    } else {
        // A modern provider does not carry its message id in the record: the
        // event -> message id mapping lives in the provider's WEVT_TEMPLATE
        // resource, keyed by event identifier and version.
        const auto resolved =
            catalog.event_message_identifier(*provider, event_identifier, version);
        if (!resolved) {
            // Classic sources still fall back to the raw event id, which is
            // how their message tables are keyed. For a modern provider there
            // is nothing to fall back to, and guessing would produce
            // confident nonsense.
            if (!provider->classic) return std::nullopt;
        } else {
            message_id = *resolved;
        }
    }

    // The format, split into literal text and inserts once per event type.
    // Only a non-empty format is kept: message() remembers an empty one as a
    // miss, so the next event of the type must see that miss, not the text.
    const message_catalog::prepared_key key{
        static_cast<std::size_t>(provider - catalog.providers_.data()), message_id, event_identifier, version};
    auto found = catalog.prepared_.find(key);
    if (found == catalog.prepared_.end()) {
        auto templ = catalog.message(*provider, message_id, false);
        if (!templ) return std::nullopt;
        if (templ->empty()) return std::string{};
        found = catalog.prepared_.emplace(key, message_catalog::prepare_format(*templ)).first;
    }
    message_catalog::prepared_message& prepared = found->second;

    // Gather the inserts in document order, which is template item order:
    // %1 is the first item, %2 the second, and so on.
    //
    // Classic events and most modern ones put the values directly under
    // <EventData>. A modern provider with a custom manifest schema instead
    // emits <UserData> holding a single provider-defined wrapper element whose
    // children are the values -- Microsoft-Windows-Servicing does this. The
    // wrapper is not itself an insert, so descend through it.
    //
    // A string value is used where it lies; only other values are turned into
    // text, into `converted`, which is reserved up front so the views into it
    // stay put.
    std::vector<std::string_view> inserts;
    std::vector<std::string> converted;
    const dom_node* event = root.child("Event");
    if (event != nullptr) {
        const dom_node* data = event->child("EventData");
        if (data == nullptr) {
            if (const dom_node* user_data = event->child("UserData");
                user_data != nullptr && user_data->children.size() == 1) {
                data = &user_data->children.front();
            }
        }
        if (data != nullptr) {
            inserts.reserve(data->children.size());
            converted.reserve(data->children.size());
            for (const dom_node& d : data->children) {
                if (!d.has_text) {
                    inserts.emplace_back();
                } else if (const auto* s = std::get_if<std::string>(&d.text.data()); s != nullptr) {
                    inserts.emplace_back(*s);
                } else {
                    converted.push_back(d.text.to_string());
                    inserts.emplace_back(converted.back());
                }
            }
        }
    }

    std::string out;
    out.reserve(prepared.format_size + 64);
    for (const message_catalog::prepared_message::piece& piece : prepared.pieces) {
        if (piece.insert == 0) {
            out += piece.text;
        } else if (piece.insert <= inserts.size()) {
            // An item whose template declares a value map renders through it:
            // the record carries 5000, Windows shows "Absent". Fall back to
            // the raw value when there is no map or no matching entry, rather
            // than dropping information.
            const std::string_view raw = inserts[piece.insert - 1];
            if (auto mapped = catalog.render_prepared_insert(*provider, prepared, event_identifier, version,
                                                             piece.insert, raw))
                out += *mapped;
            else
                out += raw;
        } else {
            out += piece.text;  // no such insert: leave it visible
        }
    }

    return trim(out);
}

message_catalog::prepared_message message_catalog::prepare_format(const std::string& t) {
    // Apply the message-text escapes FormatMessage defines. Because the
    // lookup used FORMAT_MESSAGE_IGNORE_INSERTS, the template still carries
    // them verbatim and it is on us to interpret them.
    //
    //   %%        a literal percent        %.   a literal period
    //   %!        a literal exclamation    %b   a space
    //   %n        hard line break          %r   hard carriage return
    //   %\        suppress the line break
    //   %N        insert N, optionally followed by a printf spec in !...!
    //
    // The !...! spec matters: a template of "%1!S!" must not leave "!S!"
    // behind in the output. Inserts are already strings, so the spec is
    // consumed and the value written as-is, which is what !s! / !S! mean --
    // and those are what event messages overwhelmingly use.
    //
    // This walks the format exactly as rendering it once used to, but records
    // literal runs and inserts instead of output; an insert keeps the text
    // it was written as, for events that have no such insert.
    prepared_message m;
    m.format_size = t.size();
    std::string literal;
    const auto flush = [&] {
        if (literal.empty()) return;
        m.pieces.push_back({0, std::move(literal)});
        literal.clear();
    };

    for (std::size_t i = 0; i < t.size();) {
        if (t[i] != '%') { literal.push_back(t[i++]); continue; }
        if (i + 1 >= t.size()) { literal.push_back(t[i++]); continue; }

        const char c = t[i + 1];
        if (std::isdigit(static_cast<unsigned char>(c)) == 0) {
            switch (c) {
                case '%':  literal.push_back('%');  i += 2; continue;
                case '.':  literal.push_back('.');  i += 2; continue;
                case '!':  literal.push_back('!');  i += 2; continue;
                case 'b':  literal.push_back(' ');  i += 2; continue;
                case 'n':  literal.push_back('\n'); i += 2; continue;
                case 'r':  literal.push_back('\r'); i += 2; continue;
                case '\\': i += 2; continue;  // suppress the line break
                default:   literal.push_back(t[i++]); continue;
            }
        }

        std::size_t j = i + 1;
        std::size_t index = 0;
        while (j < t.size() && std::isdigit(static_cast<unsigned char>(t[j])) != 0 && index < 1000) {
            index = index * 10 + static_cast<std::size_t>(t[j] - '0');
            ++j;
        }

        // %0 ends the message text without a trailing newline.
        if (index == 0) break;

        if (j < t.size() && t[j] == '!') {
            const std::size_t close = t.find('!', j + 1);
            if (close != std::string::npos) j = close + 1;
        }

        flush();
        m.pieces.push_back({index, t.substr(i, j - i)});
        i = j;
    }
    flush();
    return m;
}

} // namespace evtx
