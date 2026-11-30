#include "aw/ids_socket_pair.hpp"

#include <cstdlib>
#include <iostream>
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
}  // namespace

int main() {
    // The reference isRawIdsSocketPairFrame vectors.
    std::vector<std::uint8_t> nwsc_feedback(44, 0);
    nwsc_feedback[1] = 42;
    check(!aw::looks_like_ids_socket_pair_frame(nwsc_feedback), "an NWSC feedback frame is not socket-pair");
    std::vector<std::uint8_t> nwsc_op(81, 0);
    nwsc_op[1] = 79;
    check(!aw::looks_like_ids_socket_pair_frame(nwsc_op), "an NWSC operation frame is not socket-pair");
    std::vector<std::uint8_t> nwsc_normal(135, 0);
    nwsc_normal[1] = 133;
    check(!aw::looks_like_ids_socket_pair_frame(nwsc_normal), "an NWSC normal frame is not socket-pair");

    std::vector<std::uint8_t> ids_data(105, 0);
    ids_data[4] = 100;
    check(aw::looks_like_ids_socket_pair_frame(ids_data), "a socket-pair DATA frame is recognized");
    std::vector<std::uint8_t> ids_protobuf(55, 0);
    ids_protobuf[0] = 3;
    ids_protobuf[4] = 50;
    check(aw::looks_like_ids_socket_pair_frame(ids_protobuf), "a socket-pair PROTOBUF frame is recognized");
    std::vector<std::uint8_t> ids_handshake(9, 0);
    ids_handshake[0] = 4;
    ids_handshake[4] = 4;
    ids_handshake[8] = 1;
    check(aw::looks_like_ids_socket_pair_frame(ids_handshake), "the socket-pair handshake is recognized");
    check(!aw::looks_like_ids_socket_pair_frame(std::span<const std::uint8_t>(ids_data).subspan(0, 3)),
          "a short prefix is not conclusive");
    std::vector<std::uint8_t> unknown(9, 0);
    unknown[0] = 0x30;
    check(!aw::looks_like_ids_socket_pair_frame(unknown), "an unknown command is not socket-pair");

    // The handshake encodes command 0x04, length 4, version 1 (9 bytes).
    const auto handshake = aw::encode_ids_socket_pair_handshake(1);
    check(handshake.size() == 9 && handshake[0] == 0x04 && handshake[1] == 0 && handshake[2] == 0 &&
              handshake[3] == 0 && handshake[4] == 4 && handshake[5] == 0 && handshake[6] == 0 &&
              handshake[7] == 0 && handshake[8] == 1,
          "the handshake frame matches the reference layout");
    check(aw::decode_ids_socket_pair_handshake(aw::IdsSocketPairFrame{0x04, {0, 0, 0, 1}}) == 1,
          "the handshake decodes its version");
    rejects([] { (void)aw::decode_ids_socket_pair_handshake(aw::IdsSocketPairFrame{0x04, {0, 0, 1}}); },
            "a short handshake body is rejected");

    // The stream decoder reassembles frames across pushes (reference StreamDecoder).
    aw::IdsSocketPairStreamDecoder decoder;
    check(decoder.push(std::span<const std::uint8_t>(handshake.data(), 3)).empty(),
          "a partial header stays buffered");
    auto frames = decoder.push(std::span<const std::uint8_t>(handshake.data() + 3, handshake.size() - 3));
    check(frames.size() == 1 && frames[0].command == 0x04 && frames[0].body.size() == 4,
          "the handshake frame completes from two pushes");

    std::vector<std::uint8_t> combined = handshake;
    const std::vector<std::uint8_t> keep_alive = {0x02, 0, 0, 0, 0};
    combined.insert(combined.end(), keep_alive.begin(), keep_alive.end());
    const std::vector<std::uint8_t> data_frame = {0x00, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc};
    combined.insert(combined.end(), data_frame.begin(), data_frame.end());
    decoder.reset();
    frames = decoder.push(combined);
    check(frames.size() == 3 && frames[0].command == 0x04 && frames[1].command == 0x02 && frames[1].body.empty() &&
              frames[2].command == 0x00 && frames[2].body.size() == 3 && frames[2].body[2] == 0xcc,
          "a burst of frames splits cleanly");

    // An unknown command still surfaces as a frame so the dispatcher can log it.
    const std::vector<std::uint8_t> unknown_frame = {0x30, 0, 0, 0, 2, 0x11, 0x22};
    decoder.reset();
    frames = decoder.push(unknown_frame);
    check(frames.size() == 1 && frames[0].command == 0x30 && frames[0].body.size() == 2,
          "an unknown command is delivered as a frame");

    // An oversized declared length fails and clears the buffer.
    const std::vector<std::uint8_t> oversized = {0x00, 0x00, 0x20, 0x00, 0x00};
    decoder.reset();
    rejects([&] { (void)decoder.push(oversized); }, "an oversized declared length is rejected");
    check(decoder.buffered() == 0, "the buffer resets after a framing error");

    if (failures == 0) std::cout << "ids socket pair ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
