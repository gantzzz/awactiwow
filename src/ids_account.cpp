#include "aw/ids_account.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "aw/bplist.hpp"

namespace aw {
namespace {

constexpr std::size_t kMaxAccountRpcBytes = 32U * 1024U;
constexpr std::size_t kMaxPhoneNumbers = 16U;
constexpr std::size_t kMaxServiceTypes = 64U;
constexpr std::size_t kMaxServiceNameLen = 255U;
constexpr std::int64_t kSpsCommandInfo = 5;
constexpr std::int64_t kIdsAccountSyncRequest = 15;
constexpr std::int64_t kIdsAccountSyncReply = 16;
constexpr std::int64_t kIdsAccountFetchRequest = 17;
constexpr std::int64_t kIdsAccountFetchReply = 18;

[[nodiscard]] const BplistValue* find_dict_value(const BplistValue& dict, std::string_view key) noexcept {
    if (dict.type != BplistValue::Type::dictionary) {
        return nullptr;
    }
    for (const auto& entry : dict.dictionary) {
        if (entry.key == key) {
            return &entry.value;
        }
    }
    return nullptr;
}

[[nodiscard]] bool is_ascii_alpha(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

[[nodiscard]] bool is_ascii_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

[[nodiscard]] bool is_ascii_alnum(char c) noexcept {
    return is_ascii_alpha(c) || is_ascii_digit(c);
}

[[nodiscard]] bool is_ascii_hex(char c) noexcept {
    return is_ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

[[nodiscard]] bool is_valid_udid(std::string_view udid) noexcept {
    if (udid.empty() || udid.size() > 128) {
        return false;
    }
    return std::all_of(udid.begin(), udid.end(),
                       [](char c) { return is_ascii_alnum(c) || c == '-'; });
}

[[nodiscard]] bool is_valid_phone_number(std::string_view value) noexcept {
    if (value.starts_with("tel:")) {
        value.remove_prefix(4);
    }
    if (!value.empty() && value.front() == '+') {
        value.remove_prefix(1);
    }
    if (value.empty() || value.size() > 31) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), is_ascii_digit);
}

[[nodiscard]] bool is_canonical_uuid_str(std::string_view value) noexcept {
    if (value.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') {
                return false;
            }
        } else if (!is_ascii_hex(value[i])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool is_valid_service_type(std::string_view value) noexcept {
    if (value.empty() || value.size() > kMaxServiceNameLen) {
        return false;
    }
    if (!is_ascii_alnum(value.front())) {
        return false;
    }
    return std::all_of(value.begin() + 1, value.end(),
                       [](char c) { return is_ascii_alnum(c) || c == '.' || c == '_' || c == '-'; });
}

[[nodiscard]] BplistValue decode_bplist_or_throw_invalid(std::span<const std::uint8_t> encoded) {
    try {
        return decode_bplist(encoded);
    } catch (const std::invalid_argument&) {
        throw;
    } catch (const std::exception& ex) {
        throw std::invalid_argument(ex.what());
    }
}

}  // namespace

std::vector<std::uint8_t> SpsCompanionInfo::serialize() const {
    if (!is_valid_udid(udid)) {
        throw std::invalid_argument("ids_account: invalid sps-device-udid");
    }
    if (phone_numbers.size() > kMaxPhoneNumbers) {
        throw std::invalid_argument("ids_account: too many sps-phone-numbers");
    }

    std::vector<BplistValue> phone_values;
    phone_values.reserve(phone_numbers.size());
    for (const std::string& number : phone_numbers) {
        if (!is_valid_phone_number(number)) {
            throw std::invalid_argument("ids_account: invalid phone number entry");
        }
        phone_values.push_back(BplistValue::make_string(number));
    }

    std::vector<BplistValue::Entry> entries;
    entries.push_back({"command", BplistValue::make_integer(kSpsCommandInfo)});
    entries.push_back({kDeviceUdid, BplistValue::make_string(udid)});
    entries.push_back({kPhoneNumbers, BplistValue::make_array(std::move(phone_values))});

    std::vector<std::uint8_t> encoded = encode_bplist(BplistValue::make_dictionary(std::move(entries)));
    if (encoded.size() > kMaxSerializedLength) {
        throw std::invalid_argument("ids_account: serialized SpsCompanionInfo exceeds 4096 bytes");
    }
    return encoded;
}

std::string SpsCompanionInfo::summary() const {
    return "SPS companion metadata: deviceUdidPresent=true phoneNumberCount=" +
           std::to_string(phone_numbers.size());
}

SpsCompanionInfo SpsCompanionInfo::from_dictionary(const BplistValue& message) {
    if (message.type != BplistValue::Type::dictionary) {
        throw std::invalid_argument("ids_account: SpsCompanionInfo root must be a dictionary");
    }

    const BplistValue* command = find_dict_value(message, "command");
    if (command == nullptr || command->type != BplistValue::Type::integer ||
        command->integer != kSpsCommandInfo) {
        throw std::invalid_argument("ids_account: SpsCompanionInfo requires command == 5");
    }

    const BplistValue* udid_val = find_dict_value(message, kDeviceUdid);
    if (udid_val == nullptr || udid_val->type != BplistValue::Type::string ||
        !is_valid_udid(udid_val->string)) {
        throw std::invalid_argument("ids_account: invalid sps-device-udid");
    }

    const BplistValue* phones_val = find_dict_value(message, kPhoneNumbers);
    if (phones_val == nullptr || phones_val->type != BplistValue::Type::array ||
        phones_val->array.size() > kMaxPhoneNumbers) {
        throw std::invalid_argument("ids_account: invalid sps-phone-numbers");
    }

    SpsCompanionInfo info;
    info.udid = udid_val->string;
    info.phone_numbers.reserve(phones_val->array.size());
    for (const BplistValue& item : phones_val->array) {
        if (item.type != BplistValue::Type::string || !is_valid_phone_number(item.string)) {
            throw std::invalid_argument("ids_account: invalid phone number in sps-phone-numbers");
        }
        info.phone_numbers.push_back(item.string);
    }

    std::sort(info.phone_numbers.begin(), info.phone_numbers.end());
    info.phone_numbers.erase(std::unique(info.phone_numbers.begin(), info.phone_numbers.end()),
                             info.phone_numbers.end());
    return info;
}

SpsCompanionInfo SpsCompanionInfo::parse(std::span<const std::uint8_t> encoded) {
    if (encoded.size() > kMaxSerializedLength) {
        throw std::invalid_argument("ids_account: encoded SpsCompanionInfo exceeds 4096 bytes");
    }
    const BplistValue root = decode_bplist_or_throw_invalid(encoded);
    if (root.type != BplistValue::Type::dictionary || root.dictionary.size() != 3) {
        throw std::invalid_argument("ids_account: SpsCompanionInfo must be a 3-entry dictionary");
    }
    return from_dictionary(root);
}

std::optional<IdsAccountReply> ids_remote_account_accept(std::span<const std::uint8_t> payload,
                                                         const SpsReceiver& receiver) {
    if (payload.size() > kMaxAccountRpcBytes) {
        throw std::invalid_argument("ids_account: account RPC payload exceeds 32768 bytes");
    }

    const BplistValue root = decode_bplist_or_throw_invalid(payload);
    if (root.type != BplistValue::Type::dictionary || root.dictionary.empty()) {
        throw std::invalid_argument("ids_account: account RPC root must be a non-empty dictionary");
    }

    const BplistValue* command_val = find_dict_value(root, "command");
    if (command_val == nullptr || command_val->type != BplistValue::Type::integer) {
        throw std::invalid_argument("ids_account: account RPC missing integer command");
    }
    const std::int64_t command = command_val->integer;

    if (command != kIdsAccountSyncRequest && command != kIdsAccountFetchRequest) {
        return std::nullopt;
    }

    const BplistValue* unique_id_val = find_dict_value(root, "unique-id");
    if (unique_id_val == nullptr || unique_id_val->type != BplistValue::Type::string ||
        !is_canonical_uuid_str(unique_id_val->string)) {
        throw std::invalid_argument("ids_account: account RPC requires canonical UUID unique-id");
    }
    const std::string& unique_id = unique_id_val->string;

    if (command == kIdsAccountFetchRequest) {
        const BplistValue* services_val = find_dict_value(root, "serviceTypes");
        if (services_val == nullptr || services_val->type != BplistValue::Type::array ||
            services_val->array.size() > kMaxServiceTypes) {
            throw std::invalid_argument("ids_account: fetch request requires serviceTypes array <= 64");
        }

        std::vector<BplistValue::Entry> account_map;
        account_map.reserve(services_val->array.size());
        for (const BplistValue& item : services_val->array) {
            if (item.type != BplistValue::Type::string || !is_valid_service_type(item.string)) {
                throw std::invalid_argument("ids_account: invalid serviceTypes entry");
            }
            account_map.push_back({item.string, BplistValue::make_array({})});
        }

        std::vector<BplistValue::Entry> response;
        response.push_back({"unique-id", BplistValue::make_string(unique_id)});
        response.push_back({"command", BplistValue::make_integer(kIdsAccountFetchReply)});
        response.push_back({"accountMap", BplistValue::make_dictionary(std::move(account_map))});

        IdsAccountReply reply;
        reply.command = static_cast<std::uint64_t>(kIdsAccountFetchReply);
        reply.payload = encode_bplist(BplistValue::make_dictionary(std::move(response)));
        reply.summary = "remote accounts: requestedServices=" +
                        std::to_string(services_val->array.size()) + " localAccounts=0";
        return reply;
    }

    // Sync Request (command == 15).
    const BplistValue* sync_payload = find_dict_value(root, "sync-payload");
    if (sync_payload == nullptr || sync_payload->type != BplistValue::Type::dictionary) {
        throw std::invalid_argument("ids_account: sync request requires sync-payload dictionary");
    }

    bool success = false;
    std::string summary;
    const BplistValue* sync_cmd = find_dict_value(*sync_payload, "command");
    if (sync_cmd != nullptr && sync_cmd->type == BplistValue::Type::integer &&
        sync_cmd->integer == kSpsCommandInfo && receiver) {
        const SpsCompanionInfo info = SpsCompanionInfo::from_dictionary(*sync_payload);
        receiver(info);
        success = true;
        summary = info.summary() + "; persisted=true; receipt acknowledged";
    } else {
        success = false;
        summary = "account sync unsupported; success=false; no accounts changed";
    }

    std::vector<BplistValue::Entry> response;
    response.push_back({"unique-id", BplistValue::make_string(unique_id)});
    response.push_back({"command", BplistValue::make_integer(kIdsAccountSyncReply)});
    response.push_back({"success", BplistValue::make_boolean(success)});

    IdsAccountReply reply;
    reply.command = static_cast<std::uint64_t>(kIdsAccountSyncReply);
    reply.payload = encode_bplist(BplistValue::make_dictionary(std::move(response)));
    reply.summary = std::move(summary);
    return reply;
}

}  // namespace aw
