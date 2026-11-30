#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "aw/activation_archive.hpp"

namespace aw {

// Host-side activation proxy (reference MobileActivationHttpProxy): the
// Watch has no internet until setup finishes, so the host performs the
// mobileactivation HTTPS exchanges on its behalf and returns the response
// body plus the archived headers through PBBridge type 2 (ActivationData).
inline constexpr std::string_view kActivationMediumHeader = "X-iOS-Activation-Medium";
inline constexpr std::string_view kActivationMediumValue = "WiFi";
inline constexpr int kActivationMaxRedirects = 20;
inline constexpr std::size_t kActivationMaxResponseLength = 1024 * 1024;

enum class ActivationRequestKind { session, activation };

// The archived request names its own endpoint. Classify by that name first and
// only fall back to the sequence (session reply already sent) when the URL is
// unfamiliar: a Watch that re-requests the session must not be answered with a
// deviceActivation exchange.
[[nodiscard]] ActivationRequestKind classify_activation_request(std::string_view url,
                                                               ActivationRequestKind fallback);

struct ActivationHttpResponse {
    int status_code = 0;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::uint8_t> body;
};

struct ActivationProxyResult {
    bool ok = false;
    int status_code = 0;
    std::string error;
    std::vector<std::uint8_t> body;
    std::vector<std::uint8_t> archived_headers;
    std::string final_url;
    int redirects = 0;
};

// Pure helpers (unit-tested, no sockets).

// HTTP/1.1 request bytes for an https URL: the Host header is recomputed,
// the activation medium header is forced, Content-Length is set from the
// body, and Connection: close lets the reader drain to EOF.
[[nodiscard]] std::string serialize_http_request(std::string_view url, std::string_view method,
                                                 const std::vector<std::pair<std::string, std::string>>& headers,
                                                 std::span<const std::uint8_t> body);

// Splits a raw HTTP/1.1 response; supports Content-Length and chunked.
[[nodiscard]] ActivationHttpResponse parse_http_response(std::span<const std::uint8_t> raw);

// True when the buffer already holds a complete response (headers plus a
// satisfied Content-Length or the chunked terminator).
[[nodiscard]] bool response_complete(std::span<const std::uint8_t> raw);

// Resolves a redirect Location against an absolute https base; throws when
// the target is not https.
[[nodiscard]] std::string resolve_redirect_url(std::string_view base, std::string_view location);
[[nodiscard]] bool is_redirect_status(int status_code);

// Performs the exchange with TLS, manual redirects and one transport
// retry. Never throws; failures land in ActivationProxyResult.error.
[[nodiscard]] ActivationProxyResult execute_activation_https(const ActivationHttpRequest& request,
                                                             ActivationRequestKind kind);

}  // namespace aw
