// SPDX-License-Identifier: MIT
#include "evtx/system.hpp"
#include "evtx/value.hpp"

#include <cctype>
#include <variant>

namespace evtx {
namespace {

/// Numeric content of a value, accepting decimal or the `0x...` form the EVTX
/// decoder produces for hex and size types. Integral variants are taken
/// directly rather than stringified and re-parsed.
std::optional<std::uint64_t> as_number(const value* v) {
    if (v == nullptr || v->is_null()) return std::nullopt;

    if (const auto* u = std::get_if<std::uint64_t>(&v->data())) return *u;
    if (const auto* i = std::get_if<std::int64_t>(&v->data()))
        return *i < 0 ? std::nullopt : std::optional<std::uint64_t>(static_cast<std::uint64_t>(*i));
    if (const auto* b = std::get_if<bool>(&v->data()))
        return std::optional<std::uint64_t>(*b ? 1u : 0u);

    const auto* s = std::get_if<std::string>(&v->data());
    if (s == nullptr || s->empty()) return std::nullopt;

    std::string_view text = *s;
    int base = 10;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        text.remove_prefix(2);
        if (text.empty()) return std::nullopt;
    }

    std::uint64_t out = 0;
    for (char c : text) {
        const unsigned char u = static_cast<unsigned char>(c);
        int digit = -1;
        if (std::isdigit(u)) digit = u - '0';
        else if (base == 16 && u >= 'a' && u <= 'f') digit = u - 'a' + 10;
        else if (base == 16 && u >= 'A' && u <= 'F') digit = u - 'A' + 10;
        if (digit < 0) return std::nullopt;
        if (out > (0xFFFFFFFFFFFFFFFFull - static_cast<std::uint64_t>(digit)) / static_cast<std::uint64_t>(base))
            return std::nullopt;
        out = out * static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(digit);
    }
    return out;
}

std::string text_of(const value* v) {
    return (v == nullptr || v->is_null()) ? std::string{} : v->to_string();
}

std::string child_text(const dom_node* parent, std::string_view name) {
    if (parent == nullptr) return {};
    const dom_node* c = parent->child(name);
    return (c != nullptr && c->has_text) ? c->text.to_string() : std::string{};
}

std::optional<std::uint64_t> child_number(const dom_node* parent, std::string_view name) {
    if (parent == nullptr) return std::nullopt;
    const dom_node* c = parent->child(name);
    if (c == nullptr || !c->has_text) return std::nullopt;
    return as_number(&c->text);
}

std::optional<std::uint64_t> attribute_number(const dom_node* parent, std::string_view element,
                                              std::string_view attribute) {
    if (parent == nullptr) return std::nullopt;
    const dom_node* e = parent->child(element);
    if (e == nullptr) return std::nullopt;
    return as_number(e->attribute(attribute));
}

std::string attribute_text(const dom_node* parent, std::string_view element,
                           std::string_view attribute) {
    if (parent == nullptr) return {};
    const dom_node* e = parent->child(element);
    return e == nullptr ? std::string{} : text_of(e->attribute(attribute));
}

} // namespace

system_properties read_system_properties(const dom_node& root) {
    system_properties out{};

    const dom_node* event = root.child("Event");
    if (event == nullptr) return out;
    const dom_node* system = event->child("System");
    if (system == nullptr) return out;

    out.provider_name     = attribute_text(system, "Provider", "Name");
    out.provider_guid     = attribute_text(system, "Provider", "Guid");
    out.event_source_name = attribute_text(system, "Provider", "EventSourceName");

    if (const auto id = child_number(system, "EventID"))
        out.event_id = static_cast<std::uint32_t>(*id);
    // Qualifiers lives on EventID, and its presence is what marks a classic
    // event -- a value of 0 is meaningful.
    if (const dom_node* id_node = system->child("EventID"); id_node != nullptr) {
        if (const auto q = as_number(id_node->attribute("Qualifiers")))
            out.qualifiers = static_cast<std::uint32_t>(*q);
    }

    if (const auto v = child_number(system, "Version")) out.version = static_cast<std::uint8_t>(*v);
    if (const auto v = child_number(system, "Level"))   out.level   = static_cast<std::uint8_t>(*v);
    if (const auto v = child_number(system, "Opcode"))  out.opcode  = static_cast<std::uint8_t>(*v);
    if (const auto v = child_number(system, "Task"))    out.task    = static_cast<std::uint16_t>(*v);
    if (const auto v = child_number(system, "Keywords")) out.keywords = *v;
    if (const auto v = child_number(system, "EventRecordID")) out.record_id = *v;

    out.time_created = attribute_text(system, "TimeCreated", "SystemTime");
    out.channel      = child_text(system, "Channel");
    out.computer     = child_text(system, "Computer");
    out.user_id      = attribute_text(system, "Security", "UserID");

    if (const auto v = attribute_number(system, "Execution", "ProcessID"))
        out.process_id = static_cast<std::uint32_t>(*v);
    if (const auto v = attribute_number(system, "Execution", "ThreadID"))
        out.thread_id = static_cast<std::uint32_t>(*v);

    out.activity_id         = attribute_text(system, "Correlation", "ActivityID");
    out.related_activity_id = attribute_text(system, "Correlation", "RelatedActivityID");

    return out;
}

const dom_node* data_container(const dom_node& root) {
    const dom_node* event = root.child("Event");
    if (event == nullptr) return nullptr;

    if (const dom_node* data = event->child("EventData"); data != nullptr) return data;

    // A provider with a custom manifest schema emits UserData holding a single
    // provider-defined wrapper whose children are the values.
    if (const dom_node* user_data = event->child("UserData");
        user_data != nullptr && user_data->children.size() == 1) {
        return &user_data->children.front();
    }
    return nullptr;
}

const value* data_field(const dom_node& root, std::string_view name) {
    const dom_node* data = data_container(root);
    if (data == nullptr) return nullptr;

    for (const dom_node& child : data->children) {
        // <Data Name="X">v</Data> for EventData; <X>v</X> inside a UserData
        // wrapper.
        if (const value* attribute = child.attribute("Name");
            attribute != nullptr && attribute->to_string() == name) {
            return child.has_text ? &child.text : nullptr;
        }
        if (child.name == name) return child.has_text ? &child.text : nullptr;
    }
    return nullptr;
}

std::vector<const value*> data_values(const dom_node& root) {
    std::vector<const value*> out;
    const dom_node* data = data_container(root);
    if (data == nullptr) return out;

    out.reserve(data->children.size());
    for (const dom_node& child : data->children)
        out.push_back(child.has_text ? &child.text : nullptr);
    return out;
}

} // namespace evtx
