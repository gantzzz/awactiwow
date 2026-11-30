#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace aw {

// IDSFoundation socket-pair framing. It travels directly on an accepted
// NWSC data flow (one reassembled TCP byte stream): a command byte followed
// by a big-endian u32 body length. Mirrors IdsSocketPairCodec on the
// reference side; the NWSC handshake is over once the peer accepts, and
// every later byte on the flow is a socket-pair frame.
inline constexpr std::uint8_t kIdsSocketPairData = 0x00;
inline constexpr std::uint8_t kIdsSocketPairAck = 0x01;
inline constexpr std::uint8_t kIdsSocketPairKeepAlive = 0x02;
inline constexpr std::uint8_t kIdsSocketPairProtobuf = 0x03;
inline constexpr std::uint8_t kIdsSocketPairHandshake = 0x04;
inline constexpr std::uint8_t kIdsSocketPairDictionary = 0x06;
inline constexpr std::uint8_t kIdsSocketPairAppAck = 0x07;
inline constexpr std::uint8_t kIdsSocketPairFragment = 0x15;
inline constexpr std::uint8_t kIdsSocketPairResourceTransfer = 0x16;
inline constexpr std::uint8_t kIdsSocketPairExpiredAck = 0x25;
inline constexpr std::uint8_t kIdsSocketPairServiceMap = 0x27;

inline constexpr std::size_t kIdsSocketPairHeaderLength = 5;
inline constexpr std::size_t kIdsSocketPairMaxFrame = 1024U * 1024U;

struct IdsSocketPairFrame {
    std::uint8_t command = 0;
    std::vector<std::uint8_t> body;
};

// The handshake announces the framing version; the reference sends version 1
// from the accepting side first and answers the peer's handshake with the
// same frame.
[[nodiscard]] std::vector<std::uint8_t> encode_ids_socket_pair_handshake(std::uint32_t version);
[[nodiscard]] std::uint32_t decode_ids_socket_pair_handshake(const IdsSocketPairFrame& frame);

// The reference's isRawIdsSocketPairFrame disambiguation: true when the
// leading bytes cannot be an NWSC frame but parse as a socket-pair header.
// Guarded for partial headers (a too-short prefix is never conclusive).
[[nodiscard]] bool looks_like_ids_socket_pair_frame(std::span<const std::uint8_t> bytes);

// Splits one flow's byte stream into complete socket-pair frames, mirroring
// IdsSocketPairCodec.StreamDecoder.
class IdsSocketPairStreamDecoder {
public:
    [[nodiscard]] std::vector<IdsSocketPairFrame> push(std::span<const std::uint8_t> bytes);
    void reset();
    [[nodiscard]] std::size_t buffered() const { return buffer_.size(); }

private:
    std::vector<std::uint8_t> buffer_;
};

}  // namespace aw
