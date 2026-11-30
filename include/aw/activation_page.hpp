#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// Albert sometimes answers device activation with a BuddyML page instead of
// a signed activation record. Such a page stays on the host. The watch cannot
// parse it.
enum class ActivationPageKind { form, alert, retry };

struct ActivationPage {
    ActivationPageKind kind = ActivationPageKind::retry;
    std::optional<std::string> page_name;
    std::optional<std::string> title;
    std::optional<std::string> message;
    std::optional<std::string> masked_account;
    std::optional<std::string> activation_info_base64;
    std::optional<std::string> submit_url;
    std::vector<std::string> fields;
};

[[nodiscard]] bool is_activation_challenge_page(std::span<const std::uint8_t> body);
[[nodiscard]] ActivationPage classify_activation_page(std::span<const std::uint8_t> body);

// A signed Albert body is forwarded exactly as received. Rewriting it breaks
// the activation signature checked by the watch.
[[nodiscard]] std::vector<std::uint8_t> activation_delivery_body(std::span<const std::uint8_t> body);

}  // namespace aw
