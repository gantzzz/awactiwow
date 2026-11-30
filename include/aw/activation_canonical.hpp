#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aw {

// Albert answers a successful activation POST with a compact XML plist plus
// an ARS header carrying the activation signature; mobileactivationd verifies
// ARS over the exact delivered bytes, so the default is to forward Albert's
// bytes untouched. Canonical re-serialization exists for the on-device
// delivery experiments only.
struct ActivationDeliveryResult {
    std::vector<std::uint8_t> body;
    std::string variant;
    std::size_t input_length = 0;
    bool changed = false;
    std::string note;
};

// Pure transform with an explicit variant; never throws. Anything that is not
// an XML plist carrying an ActivationRecord key is delivered untouched.
[[nodiscard]] ActivationDeliveryResult canonicalize_activation_response(std::span<const std::uint8_t> body,
                                                                        const std::string& variant);

// The standard Apple XML plist serialization (header + DOCTYPE, tab indent,
// 68-column base64 data lines).
[[nodiscard]] std::vector<std::uint8_t> write_apple_xml_plist(const struct BplistValue& root);

// Parses a machine-generated Apple XML plist document. No network, no external DTD.
[[nodiscard]] BplistValue parse_xml_plist(std::span<const std::uint8_t> body);

}  // namespace aw
