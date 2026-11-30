#include "aw/activation_archive.hpp"
#include "aw/activation_proxy.hpp"
#include "aw/ids_socket_pair_messages.hpp"
#include "aw/pbbridge.hpp"

#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Host-side activation proxy coverage: pure HTTP framing helpers plus the
// PBBridge type 2 reply contract (ActivationData with the fetch UUID).
// The TLS exchange itself is exercised live (awactiwow test-https).

namespace {

int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

bool rejected(auto&& call) {
    try {
        const auto unused = call();
        (void)unused;
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

std::string as_text(std::span<const std::uint8_t> bytes) {
    return std::string(bytes.begin(), bytes.end());
}

void test_serialize_request() {
    const std::string body = "abc";
    const auto request = aw::serialize_http_request(
        "https://gsp-ssl.ls.apple.com/ds.php?x=1", "POST",
        {{"Accept", "*/*"}, {"Content-Type", "text/xml"}, {"Host", "ignored.example"}, {"X-iOS-Activation-Medium", "WRONG"}},
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()));
    check(request.rfind("POST /ds.php?x=1 HTTP/1.1\r\n", 0) == 0, "the request line carries method and target");
    check(request.find("Host: gsp-ssl.ls.apple.com\r\n") != std::string::npos, "the Host header is recomputed");
    check(request.find("Host: ignored.example") == std::string::npos, "an archived Host header is dropped");
    check(request.find("X-iOS-Activation-Medium: WiFi\r\n") != std::string::npos,
          "the activation medium header is forced to WiFi");
    check(request.find("X-iOS-Activation-Medium: WRONG") == std::string::npos,
          "an archived medium header is replaced");
    check(request.find("Content-Length: 3\r\n") != std::string::npos, "Content-Length matches the body");
    check(request.find("Connection: close\r\n") != std::string::npos, "the connection closes after the response");
    check(request.ends_with("\r\n\r\nabc"), "the body follows the blank line");
    check(rejected([] { return aw::serialize_http_request("http://plain.example/", "GET", {}, {}); }),
          "plain http URLs are rejected");
}

void test_parse_response() {
    const std::string response =
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Apple-Test: b\r\n\r\nxyz";
    const auto parsed = aw::parse_http_response(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(response.data()), response.size()));
    check(parsed.status_code == 200, "the status code parses");
    check(as_text(parsed.body) == "xyz", "the Content-Length body parses");
    bool found = false;
    for (const auto& [name, value] : parsed.headers) {
        if (name == "X-Apple-Test" && value == "b") found = true;
    }
    check(found, "response headers keep their names and values");

    const std::string chunked =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    const auto dechunked = aw::parse_http_response(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(chunked.data()), chunked.size()));
    check(as_text(dechunked.body) == "abcde", "chunked bodies dechunk");

    const std::string rejected_response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    const auto not_found = aw::parse_http_response(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(rejected_response.data()), rejected_response.size()));
    check(not_found.status_code == 404, "error statuses parse");

    const std::string truncated = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort";
    check(rejected([&] {
              return aw::parse_http_response(
                  std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(truncated.data()), truncated.size()));
          }),
          "a truncated body is rejected");

    check(aw::response_complete(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(response.data()),
                                                              response.size())),
          "a complete Content-Length response is detected");
    check(!aw::response_complete(std::span<const std::uint8_t>(
              reinterpret_cast<const std::uint8_t*>(response.data()), response.size() - 2)),
          "a partial body is not complete");
    check(aw::response_complete(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(chunked.data()),
                                                              chunked.size())),
          "a complete chunked response is detected");

    // Regression: header lines without ':' are ignored.
    const std::string colonless =
        "HTTP/1.1 200 OK\r\nBadHeaderLineWithoutColon\r\nContent-Length: 2\r\nX-Ok: yes\r\n\r\nok";
    const auto parsed_colonless = aw::parse_http_response(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(colonless.data()), colonless.size()));
    check(parsed_colonless.status_code == 200 && as_text(parsed_colonless.body) == "ok" &&
              parsed_colonless.headers.size() == 2,
          "header lines without a colon are ignored");
}

void test_redirect_helpers() {
    check(aw::resolve_redirect_url("https://a.example/x/y", "/z") == "https://a.example/z",
          "an absolute path resolves against the origin");
    check(aw::resolve_redirect_url("https://a.example/x/y", "//c.example/p") == "https://c.example/p",
          "a scheme-relative location resolves");
    check(aw::resolve_redirect_url("https://a.example/x/y", "next") == "https://a.example/x/next",
          "a relative location resolves against the directory");
    check(aw::resolve_redirect_url("https://a.example:8443/x", "/z") == "https://a.example:8443/z",
          "a non-default port survives");
    check(rejected([] { return aw::resolve_redirect_url("https://a.example/x", "http://b.example/"); }),
          "non-https redirect targets are rejected");
    check(aw::is_redirect_status(301) && aw::is_redirect_status(302) && aw::is_redirect_status(303) &&
              aw::is_redirect_status(307) && aw::is_redirect_status(308) && !aw::is_redirect_status(200),
          "redirect statuses are classified");
    check(aw::kActivationMaxRedirects == 20 && aw::kActivationMediumValue == "WiFi",
          "the proxy constants match the reference");
}

void test_activation_data_contract() {
    aw::PbBridgeMessage data;
    data.kind = aw::PbBridgeKind::proxy_activation;
    data.primary = {'b', 'o', 'd', 'y'};
    data.secondary = {'h', 'e', 'a', 'd'};
    data.has_secondary = true;
    const auto decoded = aw::decode_pbbridge(aw::PbBridgeKind::proxy_activation, aw::encode_pbbridge(data));
    check(decoded.primary == data.primary && decoded.has_secondary && decoded.secondary == data.secondary,
          "ActivationData round-trips body plus archived headers");

    aw::PbBridgeMessage fetch;
    fetch.kind = aw::PbBridgeKind::proxy_activation;
    fetch.primary = {'r', 'e', 'q'};
    const auto fetch_decoded = aw::decode_pbbridge(aw::PbBridgeKind::proxy_activation, aw::encode_pbbridge(fetch));
    check(fetch_decoded.primary == fetch.primary && !fetch_decoded.has_secondary,
          "the Watch fetch carries only the archived request");

    aw::IdsAppMessage reply;
    reply.kind = aw::IdsAppMessageKind::Protobuf;
    reply.protobuf_type = static_cast<std::uint16_t>(aw::PbBridgeKind::proxy_activation);
    reply.protobuf_response = false;
    reply.sequence = 5;
    reply.stream_id = 1;
    reply.flags = aw::kIdsAppFlagHasTopic;
    reply.message_uuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFF0005";
    reply.peer_response_identifier = "11111111-2222-3333-4444-555555555555";
    reply.topic = std::string(aw::kPbBridgeService);
    reply.payload = aw::encode_pbbridge(data);
    const auto encoded = aw::encode_ids_app_message(reply);
    aw::IdsSocketPairFrame frame;
    frame.command = encoded[0];
    frame.body.assign(encoded.begin() + aw::kIdsSocketPairHeaderLength, encoded.end());
    const auto back = aw::decode_ids_app_message(frame);
    check(back.kind == aw::IdsAppMessageKind::Protobuf && back.protobuf_response == false &&
              back.peer_response_identifier == reply.peer_response_identifier &&
              back.topic == aw::kPbBridgeService,
          "the reply envelope names the fetch UUID without a response flag");
    const auto payload = aw::decode_pbbridge(aw::PbBridgeKind::proxy_activation, back.payload);
    check(payload.primary == data.primary && payload.secondary == data.secondary,
          "the reply payload keeps the response body and headers");
}

}  // namespace

void test_request_kind_classification() {
    // The endpoint named inside the archived request wins over the sequence.
    check(aw::classify_activation_request("https://albert.apple.com/deviceservices/drmHandshake",
                                          aw::ActivationRequestKind::activation) ==
              aw::ActivationRequestKind::session,
          "a drmHandshake request is a session even after a session reply");
    check(aw::classify_activation_request("https://albert.apple.com/deviceservices/deviceActivation",
                                          aw::ActivationRequestKind::session) ==
              aw::ActivationRequestKind::activation,
          "a deviceActivation request is the activation exchange");
    check(aw::classify_activation_request("", aw::ActivationRequestKind::session) ==
              aw::ActivationRequestKind::session,
          "an unrecognized URL falls back to the sequence");
}

int main() {
    test_request_kind_classification();
    test_serialize_request();
    test_parse_response();
    test_redirect_helpers();
    test_activation_data_contract();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "activation proxy ok\n";
    return 0;
}
