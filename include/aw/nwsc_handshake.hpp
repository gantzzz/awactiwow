#pragma once

#include "aw/nw_service_connector.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace aw {

enum class NwscIncomingDisposition { accepted, waiting_for_remote_key, rejected_transient, rejected_by_policy };

enum class NwscVerificationDecision { verified, needs_newer_key, reject_stale_or_forged };

enum class NwscKeyUpdate { stored_first, stored_same_key, stored_replaced_key, ignored_older };

struct NwscIncomingResult {
    NwscIncomingDisposition disposition = NwscIncomingDisposition::rejected_transient;
    // 44-byte feedback frame to send back on the request connection; empty when none.
    std::vector<std::uint8_t> feedback;
    bool start_reverse_key_probe = false;
    bool retry_hint = false;
};

// Peer Ed25519 key state; mirrors NwServiceConnectorCodec.RemotePublicKeyStore
// (uint64 sequence plus the raw 32-byte key per endpoint).
class NwscRemoteKeyStore final {
public:
    [[nodiscard]] NwscKeyUpdate observe_feedback(const NwscFeedback& feedback);
    [[nodiscard]] NwscVerificationDecision evaluate(const NwscMessage& request) const;
    void seed_key(std::span<const std::uint8_t, kNwscPublicKeyLength> public_ed25519);
    [[nodiscard]] bool has_key() const noexcept { return has_key_; }

private:
    bool has_key_ = false;
    std::uint64_t sequence_ = 0;
    std::array<std::uint8_t, kNwscPublicKeyLength> public_{};
};

// Connector-lifetime NWSC handshake for one peer endpoint; mirrors
// NwServiceConnectorHandshake. The shared sequence allocator versions every
// feedback frame exactly like Network.framework does (a fresh local sequence,
// not a request echo).
class NwscHandshake final {
public:
    NwscHandshake(std::span<const std::uint8_t, kNwscPrivateKeyLength> private_ed25519,
                  NwscSequenceAllocator& sequences);

    // SHA-256(purpose || address) becomes the Ed25519 private key; the
    // reference derives both endpoint keys this way (IDS-CLASS-D/IDS-CLASS-C).
    [[nodiscard]] static NwscHandshake derive(std::span<const std::uint8_t> purpose,
                                              std::span<const std::uint8_t, 16> address,
                                              NwscSequenceAllocator& sequences);

    [[nodiscard]] NwscIncomingResult receive_incoming_request(const NwscMessage& request, bool service_allowed);
    [[nodiscard]] std::pair<std::uint64_t, std::vector<std::uint8_t>> start_key_probe(std::uint16_t local_port);
    [[nodiscard]] std::vector<NwscIncomingResult> receive_key_probe_feedback(const NwscFeedback& feedback);
    [[nodiscard]] bool key_probe_pending() const noexcept { return probe_sequence_.has_value(); }
    [[nodiscard]] std::span<const std::uint8_t, kNwscPublicKeyLength> local_public() const noexcept { return public_; }

private:
    struct PendingIncoming {
        NwscMessage request;
        bool service_allowed = false;
    };

    [[nodiscard]] std::vector<std::uint8_t> make_feedback(std::uint8_t flags);
    [[nodiscard]] NwscIncomingResult reject_incoming(bool by_policy);
    [[nodiscard]] NwscIncomingResult decide_verified_incoming(const NwscMessage& request, bool service_allowed);

    std::array<std::uint8_t, kNwscPrivateKeyLength> private_{};
    std::array<std::uint8_t, kNwscPublicKeyLength> public_{};
    NwscSequenceAllocator* sequences_ = nullptr;
    NwscRemoteKeyStore remote_keys_{};
    std::vector<PendingIncoming> pending_incoming_{};
    std::optional<std::uint64_t> probe_sequence_{};
};

// Splits an NWSC connection byte stream into frames like the reference
// PreludeBuffer and active-service splitter: a u16 BE body length that must
// be 42, 79 or 91..346, then the body. Throws on an impossible length.
class NwscFrameSplitter final {
public:
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> push(std::span<const std::uint8_t> bytes);
    [[nodiscard]] std::size_t buffered() const noexcept { return buffer_.size(); }

private:
    std::vector<std::uint8_t> buffer_;
};

}  // namespace aw
