#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "aw/ids_socket_pair.hpp"

namespace aw {

// Application-level flags from the reference IdsSocketPairCodec.
inline constexpr std::uint8_t kIdsAppFlagExpectsPeerResponse = 0x01;
inline constexpr std::uint8_t kIdsAppFlagCompressed = 0x02;
inline constexpr std::uint8_t kIdsAppFlagWantsAppAck = 0x04;
inline constexpr std::uint8_t kIdsAppFlagHasExpiry = 0x08;
inline constexpr std::uint8_t kIdsAppFlagHasTopic = 0x10;
inline constexpr std::uint8_t kIdsAppFlagDidWakeHint = 0x20;
inline constexpr std::uint8_t kIdsAppKnownFlags = 0x3f;

inline constexpr std::size_t kIdsAppFragmentFrameLimit = 8000;
inline constexpr std::size_t kIdsAppFragmentMetadataLength = 12;
inline constexpr std::size_t kIdsAppFragmentSliceCapacity =
    kIdsAppFragmentFrameLimit - kIdsSocketPairHeaderLength - kIdsAppFragmentMetadataLength;
inline constexpr std::size_t kIdsAppMaxInFlightFragments = 16;

enum class IdsAppMessageKind {
    Data,  // includes dictionary (0x06) and resource transfer (0x16)
    Protobuf,
    Ack,
    ExpiredAck,
    KeepAlive,
    Handshake,
    AppAck,
    Fragment,
    ServiceMap,
    Unknown,
};

// One decoded application-level socket-pair message. Fields are populated per
// kind; the common fields mirror the reference Message subclasses.
struct IdsAppMessage {
    IdsAppMessageKind kind = IdsAppMessageKind::Unknown;
    std::uint8_t command = 0;

    // Data / Protobuf / AppAck common fields.
    std::uint32_t sequence = 0;
    std::uint16_t stream_id = 0;
    std::uint8_t flags = 0;
    std::string peer_response_identifier;  // empty = absent
    std::string message_uuid;              // empty = absent
    std::string topic;                     // empty = absent
    std::vector<std::uint8_t> payload;
    bool has_expiry = false;
    std::uint32_t expiry_seconds = 0;

    // Protobuf.
    std::uint16_t protobuf_type = 0;
    bool protobuf_response = false;

    // Handshake.
    std::uint32_t handshake_version = 0;

    // Fragment.
    std::uint32_t fragment_id = 0;
    std::uint32_t fragment_index = 0;
    std::uint32_t fragment_count = 0;

    // ServiceMap.
    std::uint8_t service_map_reason = 0;
    std::string service_map_name;

    // Unknown.
    std::string unknown_body_hex_prefix;
};

// Canonical UUID form (8-4-4-4-12, hex, either case), as the reference
// requireCanonicalUuid accepts.
[[nodiscard]] bool is_canonical_uuid(const std::string& value);

// Decodes one frame into an application message. Data/Protobuf payloads are
// decompressed here (gzip/zlib/raw fallback chain) and FLAG_COMPRESSED is
// cleared when it applied, mirroring the reference parse path.
[[nodiscard]] IdsAppMessage decode_ids_app_message(const IdsSocketPairFrame& frame);

[[nodiscard]] std::vector<std::uint8_t> encode_ids_app_message(const IdsAppMessage& message);
[[nodiscard]] std::vector<std::uint8_t> encode_ids_ack(std::uint32_t sequence, bool expired);
[[nodiscard]] std::vector<std::uint8_t> encode_ids_keep_alive();
[[nodiscard]] std::vector<std::uint8_t> encode_ids_app_ack(std::uint32_t sequence, std::uint16_t stream_id,
                                                           const std::string& peer_response_identifier,
                                                           const std::string& topic);
[[nodiscard]] std::vector<std::uint8_t> encode_ids_service_map(std::uint8_t reason, std::uint16_t stream_id,
                                                               const std::string& service_name);
// Splits one complete socket-pair frame above 8000 bytes into FRAGMENT frames
// (reference fragment()).
[[nodiscard]] std::vector<std::vector<std::uint8_t>> fragment_ids_frame(std::uint32_t fragmented_message_id,
                                                                        std::span<const std::uint8_t> frame);

// Outgoing application metadata (reference IdsApplicationMessageAllocator):
// one uint32 counter from zero; a fresh uppercase UUIDv4 per message.
class IdsAppMessageAllocator {
public:
    struct Metadata {
        std::uint32_t sequence = 0;
        std::string message_uuid;
        std::string peer_response_identifier;
    };

    [[nodiscard]] Metadata next_app_ack_for_identifier(const std::string& outgoing_response_identifier);

    // Allocates metadata for a regular outgoing message: the shared
    // sequence counter advances and a fresh uppercase UUIDv4 is attached;
    // no peer-response identifier is included.
    [[nodiscard]] Metadata next_message();

    // Same allocation as next_message; the caller carries the AppAck request
    // in the socket-pair flags (reference nextOneWayRequestingAppAck).
    [[nodiscard]] Metadata next_one_way_requesting_app_ack();

private:
    std::uint32_t next_sequence_ = 0;
    bool exhausted_ = false;
};

// Per-connection dynamic service-name/stream-ID state (reference
// IdsServiceMapState). The incoming map resolves topic-less frames; the
// outgoing map is learned from inline topics and ServiceMap frames. A topic
// seen inline three times earns one ServiceMap advertisement.
class IdsServiceMapState {
public:
    static constexpr std::uint16_t kFirstIncomingStreamId = 1;
    static constexpr std::uint8_t kAdvertisementReason = 1;
    static constexpr int kAdvertisementTopicCount = 3;

    explicit IdsServiceMapState(std::uint16_t first_incoming_stream_id = kFirstIncomingStreamId);

    struct OutgoingRoute {
        std::string service_name;
        std::uint16_t stream_id = 0;
        bool include_topic = true;
    };
    struct ServiceMapAdvertisement {
        std::uint8_t reason = kAdvertisementReason;
        std::uint16_t stream_id = 0;
        std::string service_name;
    };
    struct IncomingRoute {
        std::string service_name;
        std::optional<ServiceMapAdvertisement> advertisement;
    };

    [[nodiscard]] OutgoingRoute route_outgoing(const std::string& service_name);
    [[nodiscard]] IncomingRoute accept_incoming(const IdsAppMessage& message, const std::string& fallback_service);
    void accept_service_map(const IdsAppMessage& message);
    [[nodiscard]] std::size_t local_mapping_count() const { return incoming_by_service_.size(); }
    [[nodiscard]] std::size_t peer_mapping_count() const { return outgoing_by_service_.size(); }

private:
    [[nodiscard]] std::uint16_t ensure_incoming_mapping(const std::string& service_name);
    void associate_outgoing_mapping(const std::string& service_name, std::uint16_t stream_id);

    std::map<std::string, std::uint16_t> incoming_by_service_;
    std::map<std::uint16_t, std::string> incoming_by_id_;
    std::map<std::string, std::uint16_t> outgoing_by_service_;
    std::map<std::uint16_t, std::string> outgoing_by_id_;
    std::map<std::string, int> inline_topic_count_;
    std::map<std::string, bool> advertised_;
    std::uint16_t next_incoming_stream_id_;
};

// Reassembles fragmented socket-pair frames (reference FragmentReassembler).
// accept() returns nullopt until the message completes; a nested fragment is
// rejected. On any violation the pending assemblies are cleared and the
// error is thrown.
class IdsSocketPairFragmentReassembler {
public:
    [[nodiscard]] std::optional<IdsAppMessage> accept(const IdsAppMessage& fragment);
    void reset();

private:
    struct Assembly {
        std::uint32_t count = 0;
        std::vector<std::vector<std::uint8_t>> slices;
        std::vector<bool> present;
    };
    std::map<std::uint32_t, Assembly> assemblies_;
};

}  // namespace aw
