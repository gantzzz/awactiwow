#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace aw {

// NSKeyedArchiver codec around the NSMutableURLRequest that watchOS
// PBBridgeSupport decodes for mobileactivation HTTP exchanges. No Objective-C
// class named by an archive is ever instantiated.
struct ActivationHttpRequest {
    std::string url;
    std::string method;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::uint8_t> body;
    double timeout_seconds = 0.0;
    int cache_policy = 0;

    [[nodiscard]] int timeout_millis() const;
};

[[nodiscard]] ActivationHttpRequest decode_activation_request(std::span<const std::uint8_t> encoded);

// Response headers ride under the REQUEST key: watchOS 26.6 resolves
// _PBBridgeActivationResponseHeadersKey to the same CFString, so the response
// archive must use the request key or headers decode to nil.
[[nodiscard]] std::vector<std::pair<std::string, std::string>>
decode_activation_response_headers(std::span<const std::uint8_t> encoded);
[[nodiscard]] std::vector<std::uint8_t>
encode_activation_response_headers(const std::vector<std::pair<std::string, std::string>>& source);

}  // namespace aw
