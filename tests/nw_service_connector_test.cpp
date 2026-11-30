#include "aw/nw_service_connector.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {

int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
template <typename Fn>
void rejects(Fn&& fn, std::string_view name) {
    try {
        fn();
        check(false, name);
    } catch (const std::invalid_argument&) {
        check(true, name);
    }
}

std::array<std::uint8_t, 32> sequence(std::uint8_t first) {
    std::array<std::uint8_t, 32> out{};
    for (std::size_t index = 0; index < out.size(); ++index) {
        out[index] = static_cast<std::uint8_t>(first + index);
    }
    return out;
}

std::array<std::uint8_t, 32> public_from_private(const std::array<std::uint8_t, 32>& private_key) {
    EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, private_key.data(), private_key.size());
    std::array<std::uint8_t, 32> out{};
    std::size_t length = out.size();
    if (key == nullptr || EVP_PKEY_get_raw_public_key(key, out.data(), &length) != 1) {
        std::cerr << "FAIL: the Ed25519 public key could not be derived\n";
        ++failures;
    }
    if (key != nullptr) EVP_PKEY_free(key);
    return out;
}

std::array<std::uint8_t, 16> uuid_vector() {
    std::array<std::uint8_t, 16> out{};
    for (std::size_t index = 0; index < out.size(); ++index) {
        out[index] = static_cast<std::uint8_t>(0x10 + index);
    }
    return out;
}

}  // namespace

int main() {
    const auto private_key = sequence(0x20);
    const auto public_key = public_from_private(private_key);
    const auto wrong_public = public_from_private(sequence(0x60));
    const auto request_uuid = uuid_vector();

    const auto normal = aw::encode_nwsc_normal_start_request(0x1234, 0x0102030405060708ULL, request_uuid,
                                                             "ids-control-channel", private_key);
    check(normal.size() == 112, "the normal request frames to 93 plus the service length");
    check(normal[0] == 0 && normal[1] == 110, "the normal request declares its body length");
    check(normal[2] == 0x12 && normal[3] == 0x34, "the normal request carries the local port");
    check(normal[4] == 1 && normal[5] == 2 && normal[6] == 3 && normal[7] == 4 && normal[8] == 5 && normal[9] == 6 &&
              normal[10] == 7 && normal[11] == 8,
          "the normal request carries the sequence big-endian");
    check(std::equal(request_uuid.begin(), request_uuid.end(), normal.begin() + 12),
          "the normal request carries the request UUID");
    check(normal[28] == 19, "the normal request carries the service length");
    check(std::string(normal.begin() + 29, normal.begin() + 48) == "ids-control-channel",
          "the normal request carries the service name");

    auto zeroed = normal;
    std::fill(zeroed.begin() + 48, zeroed.end(), 0);
    const auto decoded = aw::decode_nwsc_message(normal);
    check(decoded.kind == aw::NwscMessage::Kind::NormalStart, "the normal request decodes as a normal start");
    check(decoded.normal.local_port == 0x1234 && decoded.normal.sequence == 0x0102030405060708ULL,
          "the decoded normal request keeps the port and sequence");
    check(decoded.normal.request_uuid == request_uuid, "the decoded normal request keeps the UUID");
    check(decoded.normal.service_name == "ids-control-channel", "the decoded normal request keeps the service");
    const auto transcript = aw::nwsc_signing_transcript(decoded);
    check(transcript == zeroed, "the normal transcript equals the frame with a zeroed signature");
    check(aw::verify_nwsc_signature(decoded, public_key), "the normal request signature verifies");
    check(!aw::verify_nwsc_signature(decoded, wrong_public), "a wrong key does not verify the normal request");

    const auto no_op = aw::encode_nwsc_operation_request(0x2468, 0x1112131415161718ULL, aw::kNwscOperationNoOp,
                                                         private_key);
    check(no_op.size() == 81, "the NoOp request frames to 81 bytes");
    check(no_op[0] == 0 && no_op[1] == 79, "the NoOp request declares its body length");
    check(no_op[2] == 0x24 && no_op[3] == 0x68 && no_op[4] == 0x11 && no_op[11] == 0x18,
          "the NoOp request carries the port and sequence");
    for (std::size_t offset = 12; offset < 16; ++offset) {
        check(no_op[offset] == 0, "the NoOp discriminator is zero");
    }
    check(no_op[80] == aw::kNwscOperationNoOp, "the NoOp request carries the operation code");
    auto no_op_zeroed = no_op;
    std::fill(no_op_zeroed.begin() + 16, no_op_zeroed.begin() + 80, 0);
    const auto no_op_decoded = aw::decode_nwsc_message(no_op);
    check(no_op_decoded.kind == aw::NwscMessage::Kind::Operation && no_op_decoded.operation.operation == 0 &&
              no_op_decoded.operation.local_port == 0x2468,
          "the NoOp request decodes as a NoOp operation");
    check(aw::nwsc_signing_transcript(no_op_decoded) == no_op_zeroed,
          "the operation transcript equals the frame with a zeroed signature");
    check(aw::verify_nwsc_signature(no_op_decoded, public_key), "the NoOp signature verifies");
    check(!aw::verify_nwsc_signature(no_op_decoded, wrong_public), "a wrong key does not verify the NoOp request");

    const auto retry = aw::encode_nwsc_operation_request(2, 3, aw::kNwscOperationRetry, private_key);
    check(aw::decode_nwsc_message(retry).operation.operation == aw::kNwscOperationRetry,
          "the retry operation round-trips");
    rejects([&] { (void)aw::encode_nwsc_operation_request(2, 3, 2, private_key); },
            "an unknown operation is rejected");
    rejects([&] {
        auto broken = no_op;
        broken[12] = 1;
        (void)aw::decode_nwsc_message(broken);
    }, "a nonzero operation discriminator is rejected");
    rejects([&] {
        auto broken = no_op;
        broken[80] = 3;
        (void)aw::decode_nwsc_message(broken);
    }, "an unknown operation code is rejected");

    const auto feedback = aw::encode_nwsc_feedback(0x2122232425262728ULL, aw::kNwscFeedbackAccepted, public_key);
    check(feedback.size() == 44, "the feedback frames to 44 bytes");
    check(feedback[0] == 0 && feedback[1] == 42, "the feedback declares its body length");
    check(feedback[2] == aw::kNwscFeedbackAccepted && feedback[3] == 0, "the feedback carries its flags and reserved");
    const auto feedback_decoded = aw::decode_nwsc_message(feedback);
    check(feedback_decoded.kind == aw::NwscMessage::Kind::Feedback &&
              feedback_decoded.feedback.reply_sequence == 0x2122232425262728ULL &&
              feedback_decoded.feedback.flags == aw::kNwscFeedbackAccepted &&
              feedback_decoded.feedback.public_key == public_key,
          "the feedback round-trips");
    const auto publish = aw::encode_nwsc_feedback(5, 0, public_key);
    check(aw::decode_nwsc_message(publish).feedback.flags == 0, "the zero-flag feedback publishes the key");
    rejects([&] {
        auto broken = feedback;
        broken[2] = 0xc0;
        (void)aw::decode_nwsc_message(broken);
    }, "the combined feedback flags are rejected");
    rejects([&] {
        auto broken = feedback;
        broken[3] = 1;
        (void)aw::decode_nwsc_message(broken);
    }, "a nonzero feedback reserved byte is rejected");
    rejects([&] { (void)aw::nwsc_signing_transcript(feedback_decoded); }, "feedback has no signing transcript");

    rejects([&] {
        auto broken = normal;
        broken[1] = 111;
        (void)aw::decode_nwsc_message(broken);
    }, "a body length mismatch is rejected");
    rejects([&] {
        const std::vector<std::uint8_t> short_frame{0, 5, 1, 2, 3, 4, 5};
        (void)aw::decode_nwsc_message(short_frame);
    }, "an unsupported body length is rejected");
    rejects([&] {
        std::array<std::uint8_t, 16> colliding{};
        (void)aw::encode_nwsc_normal_start_request(1, 2, colliding, "service", private_key);
    }, "a UUID colliding with the discriminator is rejected");
    rejects([&] {
        (void)aw::encode_nwsc_normal_start_request(1, 2, request_uuid, "", private_key);
    }, "an empty service name is rejected");

    std::array<std::uint8_t, 16> route{};
    const std::uint16_t route_words[8] = {0xfd74, 0x6572, 0x6d6e, 0x7573, 0x000d, 0x3ab0, 0x321c, 0xe981};
    for (std::size_t index = 0; index < 8; ++index) {
        route[index * 2] = static_cast<std::uint8_t>(route_words[index] >> 8U);
        route[index * 2 + 1] = static_cast<std::uint8_t>(route_words[index]);
    }
    check(aw::nwsc_ipv6_endpoint(route, 61315) == "fd74:6572:6d6e:7573:d:3ab0:321c:e981.61315",
          "the IPv6 endpoint renders in Darwin text form");
    const std::array<std::uint8_t, 16> compressible{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    check(aw::nwsc_ipv6_endpoint(compressible, 443) == "2001:db8::1.443",
          "the longest zero run is compacted");
    rejects([&] { (void)aw::nwsc_ipv6_endpoint(route, 0); }, "a zero endpoint port is rejected");
    const std::array<std::uint8_t, 4> v4{192, 0, 2, 4};
    check(aw::nwsc_ipv4_endpoint(v4, 7000) == "192.0.2.4:7000", "the IPv4 endpoint renders in Darwin text form");

    aw::NwscSequenceAllocator allocator(5);
    check(allocator.next() == 5 && allocator.next() == 6 && allocator.peek() == 7,
          "the allocator returns the old value and advances");
    aw::NwscSequenceAllocator wrapped(0xFFFFFFFFFFFFFFFFULL);
    check(wrapped.next() == 0xFFFFFFFFFFFFFFFFULL && wrapped.next() == 1, "the allocator skips zero after wrap");
    check(aw::NwscSequenceAllocator::apple_initial_seed(1'700'000'000'000, 123'456'789) == 1'699'999'999'938'272ULL,
          "the Apple clock seed matches boot time plus half uptime");

    const std::string store_path = "nwsc-sequence-test.tmp";
    std::filesystem::remove(store_path);
    check(aw::nwsc_sequence_store_load(store_path) == 0, "a missing store restores zero");
    aw::nwsc_sequence_store_save(store_path, 12'345'678'901'234'567'890ULL);
    check(aw::nwsc_sequence_store_load(store_path) == 12'345'678'901'234'567'890ULL,
          "the store round-trips the reservation");
    std::filesystem::remove(store_path);
    check(aw::nwsc_sequence_choose_seed(1000, 0) == 1000, "an absent reservation keeps the clock seed");
    check(aw::nwsc_sequence_choose_seed(0, 0) == 1, "a zero clock seed becomes one");
    check(aw::nwsc_sequence_choose_seed(1000, 2000) == 2000 + aw::kNwscSequenceReservationSize,
          "a persisted reservation wins and is extended");
    rejects([&] { (void)aw::nwsc_sequence_reserve_after(0xFFFFFFFFFFFFFFFFULL); },
            "an exhausted reservation is rejected");

    if (failures != 0) {
        std::cerr << failures << " checks failed\n";
        return 1;
    }
    std::cout << "ok\n";
    return 0;
}
