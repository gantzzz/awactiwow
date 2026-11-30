#include "aw/activation_page.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxPageBytes = 1024 * 1024;

std::string_view trim_ascii(std::string_view sv) {
    constexpr std::string_view kWs = " \t\r\n";
    const std::size_t first = sv.find_first_not_of(kWs);
    if (first == std::string_view::npos) {
        return {};
    }
    const std::size_t last = sv.find_last_not_of(kWs);
    return sv.substr(first, last - first + 1);
}

std::optional<std::string> extract_between(std::string_view text,
                                           std::string_view open_delim,
                                           std::string_view close_delim) {
    const std::size_t start = text.find(open_delim);
    if (start == std::string_view::npos) {
        return std::nullopt;
    }
    const std::size_t val_start = start + open_delim.size();
    const std::size_t end = text.find(close_delim, val_start);
    if (end == std::string_view::npos) {
        return std::nullopt;
    }
    const std::string_view val = text.substr(val_start, end - val_start);
    if (val.empty()) {
        return std::nullopt;
    }
    return std::string(val);
}

std::size_t find_tag_close(std::string_view text, std::size_t tag_start) {
    bool in_quotes = false;
    for (std::size_t i = tag_start; i < text.size(); ++i) {
        const char ch = text[i];
        if (ch == '"') {
            in_quotes = !in_quotes;
        } else if (ch == '>' && !in_quotes) {
            return i;
        }
    }
    return std::string_view::npos;
}

std::optional<std::string> extract_tag_attribute(std::string_view tag, std::string_view attr_name) {
    std::size_t i = 0;
    while (i < tag.size()) {
        if (tag[i] == '"') {
            const std::size_t close_q = tag.find('"', i + 1);
            if (close_q == std::string_view::npos) {
                break;
            }
            i = close_q + 1;
            continue;
        }
        if (tag.substr(i).starts_with(attr_name)) {
            const bool boundary_ok =
                (i == 0) || !std::isalnum(static_cast<unsigned char>(tag[i - 1]));
            if (boundary_ok) {
                std::size_t p = i + attr_name.size();
                while (p < tag.size() && std::isspace(static_cast<unsigned char>(tag[p]))) {
                    ++p;
                }
                if (p < tag.size() && tag[p] == '=') {
                    ++p;
                    while (p < tag.size() && std::isspace(static_cast<unsigned char>(tag[p]))) {
                        ++p;
                    }
                    if (p < tag.size() && tag[p] == '"') {
                        const std::size_t val_start = p + 1;
                        const std::size_t val_end = tag.find('"', val_start);
                        if (val_end != std::string_view::npos) {
                            return std::string(tag.substr(val_start, val_end - val_start));
                        }
                    }
                }
            }
        }
        ++i;
    }
    return std::nullopt;
}

template <typename Fn>
void for_each_tag(std::string_view text, std::string_view tag_name, Fn&& fn) {
    const std::string prefix = "<" + std::string(tag_name);
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t found = text.find(prefix, pos);
        if (found == std::string_view::npos) {
            break;
        }
        const std::size_t after_name = found + prefix.size();
        if (after_name >= text.size()) {
            break;
        }
        const char next = text[after_name];
        if (!std::isspace(static_cast<unsigned char>(next)) && next != '>' && next != '/') {
            pos = after_name;
            continue;
        }
        const std::size_t close_pos = find_tag_close(text, found);
        if (close_pos == std::string_view::npos) {
            break;
        }
        const std::string_view tag = text.substr(found, close_pos - found + 1);
        if (!fn(tag)) {
            break;
        }
        pos = close_pos + 1;
    }
}

std::optional<std::string> non_empty_opt(std::optional<std::string> val) {
    if (!val.has_value() || val->empty()) {
        return std::nullopt;
    }
    return val;
}

}  // namespace

bool is_activation_challenge_page(std::span<const std::uint8_t> body) {
    if (body.empty() || body.size() > kMaxPageBytes) {
        return false;
    }
    std::string_view text(reinterpret_cast<const char*>(body.data()), body.size());
    std::size_t i = 0;
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) {
        ++i;
    }
    return text.substr(i).starts_with("<xmlui");
}

ActivationPage classify_activation_page(std::span<const std::uint8_t> body) {
    if (!is_activation_challenge_page(body)) {
        throw std::invalid_argument("body is not an activation challenge BuddyML page");
    }

    const std::string_view text(reinterpret_cast<const char*>(body.data()), body.size());
    ActivationPage page;

    const std::size_t alert_pos = text.find("<alert ");
    if (alert_pos != std::string_view::npos) {
        page.kind = ActivationPageKind::alert;
        const std::size_t close_pos = find_tag_close(text, alert_pos);
        const std::string_view alert_tag = (close_pos == std::string_view::npos)
                                               ? text.substr(alert_pos)
                                               : text.substr(alert_pos, close_pos - alert_pos + 1);
        page.title = non_empty_opt(extract_tag_attribute(alert_tag, "title"));
        page.message = non_empty_opt(extract_tag_attribute(alert_tag, "message"));
        return page;
    }

    page.page_name = extract_between(text, "<page name=\"", "\"");
    if (auto raw_div = extract_between(text, "<div class=\"bold\">", "</div>"); raw_div.has_value()) {
        const std::string_view trimmed = trim_ascii(*raw_div);
        if (!trimmed.empty()) {
            page.masked_account = std::string(trimmed);
        }
    }
    page.activation_info_base64 = extract_between(text, "activation-info-base64=\"", "\"");

    for_each_tag(text, "editableTextRow", [&](std::string_view tag) {
        auto id_attr = extract_tag_attribute(tag, "id");
        if (id_attr.has_value() && !id_attr->empty()) {
            if (std::find(page.fields.begin(), page.fields.end(), *id_attr) == page.fields.end()) {
                page.fields.push_back(std::move(*id_attr));
            }
        }
        return true;
    });

    for_each_tag(text, "linkBarItem", [&](std::string_view tag) {
        const auto id_attr = extract_tag_attribute(tag, "id");
        if (id_attr.has_value() && *id_attr == "next") {
            const auto method_attr = extract_tag_attribute(tag, "httpMethod");
            if (method_attr.has_value() && *method_attr != "POST" && *method_attr != "post") {
                page.submit_url = std::nullopt;
            } else {
                page.submit_url = non_empty_opt(extract_tag_attribute(tag, "url"));
            }
            return false;
        }
        return true;
    });

    if (!page.fields.empty() && page.activation_info_base64.has_value() &&
        page.submit_url.has_value()) {
        page.kind = ActivationPageKind::form;
        return page;
    }

    page.kind = ActivationPageKind::retry;
    for_each_tag(text, "navigationBar", [&](std::string_view tag) {
        page.title = non_empty_opt(extract_tag_attribute(tag, "title"));
        return false;
    });
    page.message = extract_between(text, "<section footer=\"", "\"");
    return page;
}

std::vector<std::uint8_t> activation_delivery_body(std::span<const std::uint8_t> body) {
    return std::vector<std::uint8_t>(body.begin(), body.end());
}

}  // namespace aw
