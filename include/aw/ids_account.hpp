#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace aw {

// Authenticated peer SPS metadata, independent of account login or activation.
struct SpsCompanionInfo {
    static constexpr const char* kPhoneNumbers = "sps-phone-numbers";
    static constexpr const char* kDeviceUdid = "sps-device-udid";
    static constexpr std::size_t kMaxSerializedLength = 4096;

    std::string udid;
    std::vector<std::string> phone_numbers;

    [[nodiscard]] std::vector<std::uint8_t> serialize() const;
    [[nodiscard]] std::string summary() const;

    [[nodiscard]] static SpsCompanionInfo from_dictionary(const struct BplistValue& message);
    [[nodiscard]] static SpsCompanionInfo parse(std::span<const std::uint8_t> encoded);
};

// Local IDS account RPCs: the Watch asks the host for accounts (fetch) or
// reports sync receipts. The bridge owns no registered Apple accounts, so
// fetch answers with empty account arrays and sync only acknowledges a
// persisted SPS receipt.
struct IdsAccountReply {
    std::uint64_t command = 0;
    std::vector<std::uint8_t> payload;
    std::string summary;
};

using SpsReceiver = std::function<void(const SpsCompanionInfo&)>;

// Returns std::nullopt for unrelated commands (no fabricated reply).
[[nodiscard]] std::optional<IdsAccountReply>
ids_remote_account_accept(std::span<const std::uint8_t> payload, const SpsReceiver& receiver = {});

}  // namespace aw
