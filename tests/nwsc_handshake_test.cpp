#include "aw/nwsc_handshake.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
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

std::array<std::uint8_t, 32> key_bytes(std::uint8_t first) {
    std::array<std::uint8_t, 32> out{};
    for (std::size_t index = 0; index < out.size(); ++index) {
        out[index] = static_cast<std::uint8_t>(first + index);
    }
    return out;
}

std::array<std::uint8_t, 16> address_bytes(std::uint8_t first) {
    std::array<std::uint8_t, 16> out{};
    for (std::size_t index = 0; index < out.size(); ++index) {
        out[index] = static_cast<std::uint8_t>(first + index);
    }
    return out;
}

std::array<std::uint8_t, 16> uuid_bytes(std::uint8_t first) {
    return address_bytes(first);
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

// The 112-byte NWSC normal start request the Watch sent in run 18.
std::vector<std::uint8_t> live_request() {
    return {
        0x00, 0x6e, 0xef, 0x83, 0x00, 0x00, 0x00, 0x07, 0xca, 0x07, 0xdb, 0xcc, 0xf8, 0xa0, 0xbd, 0xe4,
        0x4d, 0xd6, 0x45, 0x8a, 0xb7, 0xe1, 0x0c, 0x7a, 0x79, 0xd3, 0xad, 0xaa, 0x13, 0x69, 0x64, 0x73,
        0x2d, 0x63, 0x6f, 0x6e, 0x74, 0x72, 0x6f, 0x6c, 0x2d, 0x63, 0x68, 0x61, 0x6e, 0x6e, 0x65, 0x6c,
        0x1f, 0xf3, 0x4f, 0x6a, 0xba, 0x17, 0xae, 0x25, 0x00, 0xb0, 0x99, 0x44, 0x87, 0xd1, 0xad, 0xb1,
        0x9f, 0xc6, 0x1b, 0xc7, 0xce, 0x7e, 0xc9, 0x67, 0x25, 0x4f, 0x6e, 0xe7, 0x8b, 0x55, 0xb2, 0xeb,
        0x00, 0xe4, 0x22, 0x7e, 0xf6, 0xe6, 0xff, 0x5d, 0x91, 0x9f, 0x6d, 0x1a, 0xe6, 0xa5, 0x07, 0xc5,
        0xff, 0x69, 0x53, 0xbb, 0xfd, 0x31, 0xbb, 0x8a, 0xca, 0x1d, 0x45, 0xb8, 0x11, 0x26, 0x4c, 0x0b,
    };
}

const std::uint8_t kPurpose[] = {'I', 'D', 'S', '-', 'C', 'L', 'A', 'S', 'S', '-', 'D'};
std::span<const std::uint8_t> purpose() { return std::span<const std::uint8_t>(kPurpose, sizeof(kPurpose)); }

bool public_equal(std::span<const std::uint8_t, 32> left, std::span<const std::uint8_t, 32> right) {
    return std::equal(left.begin(), left.end(), right.begin());
}

}  // namespace

int main() {
    const auto live_bytes = live_request();
    const auto live = aw::decode_nwsc_message(live_bytes);
    check(live.kind == aw::NwscMessage::Kind::NormalStart && live.normal.local_port == 61315 &&
              live.normal.sequence == 0x00000007ca07dbccULL &&
              live.normal.service_name == "ids-control-channel" && live.normal.signature.size() == 64 &&
              live.normal.request_uuid[0] == 0xf8 && live.normal.request_uuid[15] == 0xaa,
          "the run-18 Watch request decodes with the reference fields");

    aw::NwscFrameSplitter splitter;
    const auto chunked = live_request();
    check(splitter.push(std::span<const std::uint8_t>(chunked).subspan(0, 7)).empty() && splitter.buffered() == 7,
          "a partial NWSC chunk stays buffered");
    const auto split_frames = splitter.push(std::span<const std::uint8_t>(chunked).subspan(7));
    check(split_frames.size() == 1 && split_frames[0] == chunked, "the splitter completes the live frame");
    rejects(
        [] {
            aw::NwscFrameSplitter broken;
            (void)broken.push(std::vector<std::uint8_t>{0x00, 0x50, 0x00});
        },
        "an impossible body length is rejected");

    aw::NwscSequenceAllocator sequences(1000);
    auto handshake = aw::NwscHandshake::derive(purpose(), address_bytes(0x40), sequences);
    const auto first = handshake.receive_incoming_request(live, true);
    check(first.disposition == aw::NwscIncomingDisposition::waiting_for_remote_key && first.start_reverse_key_probe &&
              first.feedback.empty(),
          "an unknown-key request waits for the remote key and asks for a probe");
    const auto duplicate = handshake.receive_incoming_request(live, true);
    check(duplicate.disposition == aw::NwscIncomingDisposition::waiting_for_remote_key &&
              !duplicate.start_reverse_key_probe,
          "a duplicate request does not start a second probe");

    const auto probe = handshake.start_key_probe(61315);
    check(probe.second.size() == 81, "the key probe frame is 81 bytes");
    const auto probe_message = aw::decode_nwsc_message(probe.second);
    check(probe_message.kind == aw::NwscMessage::Kind::Operation && probe_message.operation.local_port == 61315 &&
              probe_message.operation.operation == aw::kNwscOperationNoOp &&
              aw::verify_nwsc_signature(probe_message, handshake.local_public()),
          "the key probe is a signed local NoOp for port 61315");
    rejects([&handshake] { (void)handshake.start_key_probe(61315); }, "a second probe while one is pending is refused");

    const auto watch_private = key_bytes(0x90);
    const auto watch_public = public_from_private(watch_private);
    aw::NwscSequenceAllocator watch_sequences(2000);
    auto verified_handshake = aw::NwscHandshake::derive(purpose(), address_bytes(0x60), watch_sequences);
    const auto crafted =
        aw::encode_nwsc_normal_start_request(61315, 77, uuid_bytes(0x30), "ids-control-channel", watch_private);
    const auto crafted_message = aw::decode_nwsc_message(crafted);
    const auto waiting = verified_handshake.receive_incoming_request(crafted_message, true);
    check(waiting.disposition == aw::NwscIncomingDisposition::waiting_for_remote_key && waiting.start_reverse_key_probe,
          "the crafted request waits for the probe key");

    const auto watch_feedback = aw::encode_nwsc_feedback(4242, 0x00, watch_public);
    const auto feedback_message = aw::decode_nwsc_message(watch_feedback);
    check(feedback_message.kind == aw::NwscMessage::Kind::Feedback &&
              feedback_message.feedback.reply_sequence == 4242 && feedback_message.feedback.flags == 0x00,
          "the key-publish feedback decodes");
    const auto results = verified_handshake.receive_key_probe_feedback(feedback_message.feedback);
    check(results.size() == 1 && results[0].disposition == aw::NwscIncomingDisposition::accepted &&
              !results[0].feedback.empty(),
          "after the probe feedback the pending request is accepted");
    const auto accepted_frame = aw::decode_nwsc_message(results[0].feedback);
    check(accepted_frame.kind == aw::NwscMessage::Kind::Feedback &&
              accepted_frame.feedback.flags == aw::kNwscFeedbackAccepted &&
              accepted_frame.feedback.reply_sequence != crafted_message.normal.sequence &&
              public_equal(accepted_frame.feedback.public_key, verified_handshake.local_public()),
          "the acceptance feedback publishes the local key with a fresh sequence");

    const auto wrong_private = key_bytes(0x50);
    const auto forged_same_frame = aw::encode_nwsc_normal_start_request(61315, 5, uuid_bytes(0x70), "ids-control-channel",
                                                                        wrong_private);
    const auto forged_same = aw::decode_nwsc_message(forged_same_frame);
    const auto rejected = verified_handshake.receive_incoming_request(forged_same, true);
    check(rejected.disposition == aw::NwscIncomingDisposition::rejected_transient && !rejected.feedback.empty(),
          "a forged same-sequence request is rejected transiently");

    const auto forged_newer_frame = aw::encode_nwsc_normal_start_request(61315, 9999, uuid_bytes(0x80),
                                                                         "ids-control-channel", wrong_private);
    const auto forged_newer = aw::decode_nwsc_message(forged_newer_frame);
    const auto reload = verified_handshake.receive_incoming_request(forged_newer, true);
    check(reload.disposition == aw::NwscIncomingDisposition::waiting_for_remote_key && reload.start_reverse_key_probe,
          "a newer forged sequence asks for a fresh key probe");

    aw::NwscSequenceAllocator first_sequences(1);
    aw::NwscSequenceAllocator second_sequences(2);
    auto same_one = aw::NwscHandshake::derive(purpose(), address_bytes(0x40), first_sequences);
    auto same_two = aw::NwscHandshake::derive(purpose(), address_bytes(0x40), second_sequences);
    auto different = aw::NwscHandshake::derive(purpose(), address_bytes(0x41), first_sequences);
    check(public_equal(same_one.local_public(), same_two.local_public()),
          "the derivation is deterministic for the same address");
    check(!public_equal(same_one.local_public(), different.local_public()),
          "different addresses derive different keys");

    rejects(
        [] {
            aw::NwscSequenceAllocator allocator(1);
            auto subject = aw::NwscHandshake::derive(purpose(), address_bytes(0x40), allocator);
            const auto probe_start = subject.start_key_probe(61315);
            (void)probe_start;
            (void)subject.start_key_probe(61315);
        },
        "the key probe single-flight guard holds across calls");

    if (failures == 0) std::cout << "nwsc handshake ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
