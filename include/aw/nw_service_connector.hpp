#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// NwServiceConnector v1 wire codec: the Network.framework service-connector
// handshake exchanged as TCP payloads between the companion and the Watch.
// Frames are length-prefixed with a big-endian u16 body length.
inline constexpr std::size_t kNwscLengthPrefixLength = 2;
inline constexpr std::size_t kNwscNormalFixedBodyLength = 91;
inline constexpr std::size_t kNwscNormalFixedFrameLength = 93;
inline constexpr std::size_t kNwscUuidLength = 16;
inline constexpr std::size_t kNwscPublicKeyLength = 32;
inline constexpr std::size_t kNwscPrivateKeyLength = 32;
inline constexpr std::size_t kNwscSignatureLength = 64;
inline constexpr std::size_t kNwscMaxServiceLength = 255;
inline constexpr std::uint8_t kNwscOperationNoOp = 0;
inline constexpr std::uint8_t kNwscOperationRetry = 1;
inline constexpr std::size_t kNwscOperationBodyLength = 79;
inline constexpr std::size_t kNwscOperationFrameLength = 81;
inline constexpr std::size_t kNwscFeedbackBodyLength = 42;
inline constexpr std::size_t kNwscFeedbackFrameLength = 44;
inline constexpr std::uint8_t kNwscFeedbackAccepted = 0x80;
inline constexpr std::uint8_t kNwscFeedbackRejectedByPolicy = 0x40;

struct NwscNormalStartRequest {
    std::uint16_t local_port = 0;
    std::uint64_t sequence = 0;
    std::array<std::uint8_t, 16> request_uuid{};
    std::string service_name;
    std::vector<std::uint8_t> signature;
};

struct NwscOperationRequest {
    std::uint16_t local_port = 0;
    std::uint64_t sequence = 0;
    std::uint8_t operation = 0;
    std::vector<std::uint8_t> signature;
};

struct NwscFeedback {
    std::uint64_t reply_sequence = 0;
    std::uint8_t flags = 0;
    std::array<std::uint8_t, 32> public_key{};
};

// Signed request tag union; feedback frames are never signed.
struct NwscMessage {
    enum class Kind { NormalStart, Operation, Feedback };
    Kind kind = Kind::NormalStart;
    NwscNormalStartRequest normal;
    NwscOperationRequest operation;
    NwscFeedback feedback;
};

[[nodiscard]] std::vector<std::uint8_t> encode_nwsc_normal_start_request(
    std::uint16_t local_port, std::uint64_t sequence,
    std::span<const std::uint8_t, kNwscUuidLength> request_uuid, std::string_view service_name,
    std::span<const std::uint8_t, kNwscPrivateKeyLength> private_ed25519);

// operation is kNwscOperationNoOp or kNwscOperationRetry.
[[nodiscard]] std::vector<std::uint8_t> encode_nwsc_operation_request(
    std::uint16_t local_port, std::uint64_t sequence, std::uint8_t operation,
    std::span<const std::uint8_t, kNwscPrivateKeyLength> private_ed25519);

[[nodiscard]] std::vector<std::uint8_t> encode_nwsc_feedback(
    std::uint64_t reply_sequence, std::uint8_t flags,
    std::span<const std::uint8_t, kNwscPublicKeyLength> public_ed25519);

// The transcript equals the frame with the signature region zeroed; it is
// what the connector's Ed25519 key signs. Feedback has no transcript.
[[nodiscard]] std::vector<std::uint8_t> nwsc_signing_transcript(const NwscMessage& message);

[[nodiscard]] NwscMessage decode_nwsc_message(std::span<const std::uint8_t> frame);

[[nodiscard]] bool verify_nwsc_signature(const NwscMessage& message,
                                         std::span<const std::uint8_t, kNwscPublicKeyLength> public_ed25519);

// Darwin endpoint identifiers: un-compressed-or-compacted IPv6 text, a dot,
// then the decimal port. No brackets or scope for these UTun addresses.
[[nodiscard]] std::string nwsc_ipv6_endpoint(std::span<const std::uint8_t, 16> address, std::uint16_t port);
[[nodiscard]] std::string nwsc_ipv4_endpoint(std::span<const std::uint8_t, 4> address, std::uint16_t port);

// Process-wide unsigned sequence allocator: returns the old value, skips zero
// after wrap, and seeds from the Apple wall/continuous clock formula.
class NwscSequenceAllocator final {
public:
    explicit NwscSequenceAllocator(std::uint64_t initial_sequence) : next_(initial_sequence) {}
    [[nodiscard]] std::uint64_t next() noexcept;
    [[nodiscard]] std::uint64_t peek() const noexcept { return next_; }
    [[nodiscard]] static std::uint64_t apple_initial_seed(std::int64_t wall_clock_millis,
                                                          std::int64_t elapsed_realtime_nanos);

private:
    std::uint64_t next_;
};

// Restart-safe reservation store: NWSC request sequences must stay strictly
// ahead of the peer's stored remote key sequence.
inline constexpr std::uint64_t kNwscSequenceReservationSize = 10'000'000ULL;

[[nodiscard]] std::uint64_t nwsc_sequence_store_load(const std::string& path);
void nwsc_sequence_store_save(const std::string& path, std::uint64_t next_sequence);
[[nodiscard]] std::uint64_t nwsc_sequence_choose_seed(std::uint64_t clock_seed, std::uint64_t persisted);
[[nodiscard]] std::uint64_t nwsc_sequence_reserve_after(std::uint64_t sequence);

}  // namespace aw
