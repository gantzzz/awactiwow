#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "aw/ids_socket_pair_messages.hpp"
#include "aw/registry_properties.hpp"

namespace aw {

// Initial NanoRegistry setup lanes and routing (iOS 26.6 23G71 reference).
// The exchange is multiplexed inside the accepted IDS data connections:
// the Class-D lane carries the PairingMode Check/Configure, the Class-C
// lane carries the phone full snapshot, the type-4 poll and responses.
inline constexpr std::string_view kNanoClassDTopic = "com.apple.private.alloy.bluetoothregistry";
inline constexpr std::string_view kNanoClassCTopic = "com.apple.private.alloy.bluetoothregistryclassc";
inline constexpr std::string_view kNanoPairingSessionCapability = "0b75afac-6373-41d2-a4f3-d4c1e9295a07";
inline constexpr int kNanoCompatCheck = 1;      // NanoRegistryClassDCodec Check
inline constexpr int kNanoCompatConfigure = 3;  // NanoRegistryClassDCodec Configure

// The Watch identity facts the initial setup validates (reference
// decodeWatchIdentity): everything else in the dump stays informational.
struct NanoWatchIdentity {
    std::string product_type;
    std::string model_number;
    std::int64_t chip_id = 0;
    bool has_chip_id = false;
    std::size_t capability_count = 0;
    bool pairing_session_capability = false;
    bool has_preferred_languages = false;
    bool has_current_user_locale = false;
};

// One host-side action of the initial exchange; the caller executes it
// against the live lane flows. Nothing here opens a socket.
struct NanoSetupAction {
    enum class Type {
        send_compat_check,     // Class-D PairingMode (Check=1 / Configure=3)
        send_phone_snapshot,   // Class-C type-2 phone full snapshot
        send_property_request, // Class-C type-4 Watch property poll
        send_phone_response,   // Class-C type-4 response echoing a Watch request
        transport_complete,
    };
    Type type = Type::transport_complete;
    int compat_state = kNanoCompatCheck;
    int watch_pairing_version = 0;
    std::string response_identifier;
};

// Mirrors AppleWatchInitialSetupIdsAdapter: emits the compatibility Check,
// gates the phone snapshot on the Check Alloy ACK, polls the Watch on the
// snapshot ACK, validates the first full Watch dump, then stops at
// PAIRING_TRANSPORT_COMPLETE with a Class-D Configure. It can never write
// IsPaired or start activation.
class NanoInitialSetup {
public:
    [[nodiscard]] std::vector<NanoSetupAction> start(int watch_pairing_version);
    // Records the sequence allocated for a sent action (reference
    // onPhoneMessageQueued); only the very first compatibility send is
    // tracked, exactly as the reference does.
    void note_sent(NanoSetupAction::Type type, std::uint32_t sequence);
    [[nodiscard]] std::vector<NanoSetupAction> on_ack(const std::string& lane_service, std::uint32_t sequence);
    // Fallback when the Watch never acknowledges the phone snapshot: the
    // type-4 poll still leaves (the old poll ran before the ACK exchange
    // existed without invalidating anything; reference 0.2.125 note).
    [[nodiscard]] std::vector<NanoSetupAction> on_snapshot_ack_timeout();
    [[nodiscard]] std::vector<NanoSetupAction> on_message(const std::string& lane_service,
                                                          const IdsAppMessage& message);

    [[nodiscard]] bool started() const { return started_; }
    [[nodiscard]] bool transport_complete() const { return transport_complete_; }
    [[nodiscard]] bool identity_validated() const { return identity_validated_; }
    [[nodiscard]] bool rejected() const { return rejected_; }
    [[nodiscard]] const std::string& rejection_reason() const { return rejection_reason_; }
    [[nodiscard]] const NanoWatchIdentity& identity() const { return identity_; }
    [[nodiscard]] bool is_setup_observed() const { return is_setup_observed_; }
    [[nodiscard]] std::vector<std::string> watch_preferred_languages() const;
    [[nodiscard]] std::string watch_current_user_locale() const;
    [[nodiscard]] std::size_t watch_property_count() const { return watch_property_count_; }
    [[nodiscard]] std::size_t watch_payload_bytes() const { return watch_payload_bytes_; }
    [[nodiscard]] std::optional<std::uint32_t> check_sequence() const { return check_sequence_; }
    [[nodiscard]] std::optional<std::uint32_t> snapshot_sequence() const { return snapshot_sequence_; }

private:
    void remember(const std::vector<RegistryProperty>& properties, bool full);
    void append_validation_actions(std::vector<NanoSetupAction>& actions);
    void reject(std::string reason);

    bool started_ = false;
    bool snapshot_sent_ = false;
    bool snapshot_acked_ = false;
    bool request_sent_ = false;
    bool transport_complete_ = false;
    bool identity_validated_ = false;
    bool rejected_ = false;
    bool is_setup_observed_ = false;
    int watch_version_ = 0;
    std::optional<std::uint32_t> check_sequence_;
    std::optional<std::uint32_t> snapshot_sequence_;
    std::map<std::string, RegistryProperty> accumulated_;
    NanoWatchIdentity identity_;
    std::string rejection_reason_;
    std::size_t watch_property_count_ = 0;
    std::size_t watch_payload_bytes_ = 0;
};

[[nodiscard]] bool nano_topic_is_registry(const std::string& topic);
[[nodiscard]] bool nano_lane_is_class_d(const std::string& service_name);
[[nodiscard]] bool nano_lane_is_class_c(const std::string& service_name);

// Full-UUID set codec (reference NanoRegistryUuidSetCodec): the wire value
// is a collection with an explicit isSet=true and 16-byte UUID children.
[[nodiscard]] RegistryPropertyValue make_uuid_set(const std::vector<std::string>& uuids);
[[nodiscard]] std::optional<std::set<std::string>> decode_uuid_set(const RegistryPropertyValue& value);

// Phone MiniStore payloads built from the iOS 26.6 23G71 reference profile
// (IosCompanionProfile26_6): the 60-slot full snapshot and the type-4
// property response share the same values.
[[nodiscard]] std::vector<std::uint8_t> encode_phone_full_snapshot(
    std::span<const std::uint8_t> bluetooth_address, std::uint64_t unix_milliseconds);
[[nodiscard]] std::vector<std::uint8_t> encode_phone_property_response(
    std::span<const std::uint8_t> bluetooth_address);

}  // namespace aw
