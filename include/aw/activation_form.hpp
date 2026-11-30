#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// Host-side form bodies for Albert. The signed activation record is not built
// here, and nothing is sent. Callers wipe the returned bytes after use.
struct ActivationFormField {
    std::string name;
    std::string value;
};

[[nodiscard]] std::vector<std::uint8_t> activation_submit_body(
    std::string_view activation_info_base64, std::span<const ActivationFormField> fields);
[[nodiscard]] std::vector<std::uint8_t> activation_retry_body(std::string_view activation_info_base64);

}  // namespace aw
