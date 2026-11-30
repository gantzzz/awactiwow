#include "aw/activation_archive.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef AW_TEST_FIXTURE_DIR
#define AW_TEST_FIXTURE_DIR "."
#endif

namespace {

void check(bool condition, const char* message) {
    if (!condition) {
        std::fputs(message, stderr);
        std::exit(1);
    }
}

template <typename Fn>
bool throws_argument(Fn&& fn) {
    try {
        (void)fn();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}

std::vector<std::uint8_t> read_fixture(const std::string& name) {
    const std::string path = std::string(AW_TEST_FIXTURE_DIR) + "/" + name;
    FILE* file = std::fopen(path.c_str(), "rb");
    check(file != nullptr, "fixture is missing");
    std::vector<std::uint8_t> bytes;
    int value = 0;
    while ((value = std::fgetc(file)) != EOF) bytes.push_back(static_cast<std::uint8_t>(value));
    std::fclose(file);
    return bytes;
}

bool has_header(const std::vector<std::pair<std::string, std::string>>& headers, const std::string& key,
                const std::string& value) {
    for (const auto& [name, item] : headers) {
        if (name == key && item == value) return true;
    }
    return false;
}

}  // namespace

void test_request_archive() {
    const auto request = aw::decode_activation_request(read_fixture("activation_request_archive.bplist"));
    check(request.url == "https://example.invalid/deviceActivation", "the archived URL decodes");
    check(request.method == "POST", "the archived method is POST");
    check(request.headers.size() == 3 && has_header(request.headers, "User-Agent", "ArchiveFixture/1") &&
              has_header(request.headers, "Content-Type", "application/x-apple-plist") &&
              has_header(request.headers, "Content-Length", "4"),
          "the archived headers decode");
    check(request.body == std::vector<std::uint8_t>({1, 2, 3, 4}), "the archived body decodes");
    check(request.timeout_seconds == 60.0 && request.timeout_millis() == 60000 && request.cache_policy == 1,
          "the archived timeout and cache policy decode");
}

void test_header_archives() {
    const auto decoded = aw::decode_activation_response_headers(read_fixture("activation_headers_archive.bplist"));
    check(decoded.size() == 2 && has_header(decoded, "Content-Type", "application/x-apple-plist") &&
              has_header(decoded, "X-Fixture", "value"),
          "the independent Foundation header archive decodes");

    const std::vector<std::pair<std::string, std::string>> headers = {{"X-Zeta", "last"},
                                                                      {"Content-Type", "application/x-apple-plist"}};
    const auto first = aw::encode_activation_response_headers(headers);
    const auto second = aw::encode_activation_response_headers(headers);
    check(first == second, "response header encoding is deterministic");
    const auto round = aw::decode_activation_response_headers(first);
    check(round.size() == 2 && has_header(round, "X-Zeta", "last") &&
              has_header(round, "Content-Type", "application/x-apple-plist"),
          "the encoded header archive round-trips");
}

void test_failures() {
    const auto headers = read_fixture("activation_headers_archive.bplist");
    check(throws_argument([&] { (void)aw::decode_activation_request(headers); }),
          "a headers archive is not a request archive");
    const auto truncated = std::vector<std::uint8_t>(headers.begin(), headers.end() - 1);
    check(throws_argument([&] { (void)aw::decode_activation_response_headers(truncated); }),
          "a truncated archive fails closed");
    check(throws_argument([] {
        (void)aw::encode_activation_response_headers({{"Bad\r\nHeader", "value"}});
    }), "a forbidden header name fails closed");
    check(throws_argument([] {
        (void)aw::encode_activation_response_headers({{"X-Test", "bad\r\nvalue"}});
    }), "a forbidden header value fails closed");
    check(throws_argument([] {
        (void)aw::encode_activation_response_headers({{"X-Dup", "a"}, {"x-dup", "b"}});
    }), "a case-folded duplicate name fails closed");
}

int main() {
    test_request_archive();
    test_header_archives();
    test_failures();
    std::puts("activation archive ok");
    return 0;
}
