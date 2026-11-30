#include "aw/hci.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::uint8_t kH4CommandIndicator = 0x01U;
constexpr std::uint8_t kH4EventIndicator = 0x04U;
constexpr std::uint16_t kMaxConnectionHandle = 0x0EFFU;

void validate_handle(std::uint16_t handle) {
    if (handle > kMaxConnectionHandle) {
        throw std::invalid_argument("HCI connection handle exceeds 0x0EFF");
    }
}

void validate_address_type(std::uint8_t address_type) {
    if (address_type > 1U) {
        throw std::invalid_argument("HCI LE address type must be Public (0) or Random (1)");
    }
}

void validate_h4_event(std::span<const std::uint8_t> event) {
    if (event.size() < 3U || event[0] != kH4EventIndicator) {
        throw std::invalid_argument("Invalid H4 HCI event framing");
    }
    const std::size_t param_len = static_cast<std::size_t>(event[2]);
    if (event.size() != 3U + param_len) {
        throw std::invalid_argument("H4 HCI event parameter length mismatch");
    }
}

std::uint16_t read_le16(std::uint8_t lo, std::uint8_t hi) noexcept {
    return static_cast<std::uint16_t>(lo) | (static_cast<std::uint16_t>(hi) << 8U);
}

void append_le16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
}

std::vector<std::uint8_t> begin_hci_command(std::uint16_t opcode, std::uint8_t param_len) {
    std::vector<std::uint8_t> cmd;
    cmd.reserve(4U + static_cast<std::size_t>(param_len));
    cmd.push_back(kH4CommandIndicator);
    append_le16(cmd, opcode);
    cmd.push_back(param_len);
    return cmd;
}

}  // namespace

std::optional<LeAdvertisingReport> parse_le_advertising_report(
    std::span<const std::uint8_t> event) {
    validate_h4_event(event);
    if (event[1] != 0x3EU) {
        return std::nullopt;
    }
    if (event.size() < 5U) {
        throw std::invalid_argument("LE Meta Event too short for Advertising Report");
    }
    if (event[3] != 0x02U || event[4] == 0x00U) {
        return std::nullopt;
    }
    if (event.size() < 14U) {
        throw std::invalid_argument("LE Advertising Report header truncated");
    }

    const std::uint8_t event_type = event[5];
    const std::uint8_t address_type = event[6];
    validate_address_type(address_type);

    const std::size_t data_len = static_cast<std::size_t>(event[13]);
    if (event.size() < 14U + data_len + 1U) {
        throw std::invalid_argument("LE Advertising Report payload truncated");
    }

    LeAdvertisingReport report{};
    report.event_type = event_type;
    report.address_type = address_type;
    std::copy_n(event.begin() + 7, 6, report.address.begin());
    report.data.assign(
        event.begin() + 14,
        event.begin() + static_cast<std::ptrdiff_t>(14U + data_len));
    report.rssi = static_cast<std::int8_t>(event[14U + data_len]);
    return report;
}

std::optional<LeConnectionComplete> parse_le_connection_complete(
    std::span<const std::uint8_t> event) {
    validate_h4_event(event);
    if (event[1] != 0x3EU) {
        return std::nullopt;
    }
    if (event.size() < 4U) {
        throw std::invalid_argument("LE Meta Event missing subevent code");
    }

    const std::uint8_t subevent = event[3];
    bool enhanced = false;
    if (subevent == 0x01U) {
        if (event.size() != 22U) {
            throw std::invalid_argument("LE Connection Complete event has wrong length");
        }
        enhanced = false;
    } else if (subevent == 0x0AU) {
        if (event.size() != 34U) {
            throw std::invalid_argument("LE Enhanced Connection Complete event has wrong length");
        }
        enhanced = true;
    } else {
        return std::nullopt;
    }

    if (event[4] != 0x00U) {
        throw std::runtime_error("LE Connection Complete failed with non-zero HCI status");
    }

    const std::uint16_t handle = read_le16(event[5], event[6]);
    validate_handle(handle);
    return LeConnectionComplete{handle, enhanced};
}

std::optional<HciCommandStatus> parse_hci_command_status(
    std::span<const std::uint8_t> event) {
    validate_h4_event(event);
    if (event[1] != 0x0FU) {
        return std::nullopt;
    }
    if (event.size() != 7U) {
        throw std::invalid_argument("HCI Command Status event has wrong length");
    }

    return HciCommandStatus{
        read_le16(event[5], event[6]),
        event[3],
        event[4],
    };
}

std::optional<HciDisconnectionComplete> parse_disconnection_complete(
    std::span<const std::uint8_t> event) {
    validate_h4_event(event);
    if (event[1] != 0x05U) {
        return std::nullopt;
    }
    if (event.size() != 7U) {
        throw std::invalid_argument("HCI Disconnection Complete event has wrong length");
    }

    const std::uint16_t handle = read_le16(event[4], event[5]);
    validate_handle(handle);
    return HciDisconnectionComplete{event[3], handle, event[6]};
}

std::optional<HciEncryptionChange> parse_encryption_change(
    std::span<const std::uint8_t> event) {
    validate_h4_event(event);

    bool version2 = false;
    if (event[1] == 0x08U) {
        if (event.size() != 7U) {
            throw std::invalid_argument("HCI Encryption Change v1 event has wrong length");
        }
        version2 = false;
    } else if (event[1] == 0x59U) {
        if (event.size() != 8U) {
            throw std::invalid_argument("HCI Encryption Change v2 event has wrong length");
        }
        version2 = true;
    } else {
        return std::nullopt;
    }

    const std::uint16_t handle = read_le16(event[4], event[5]);
    validate_handle(handle);
    const std::uint8_t key_size = version2 ? event[7] : 0U;
    return HciEncryptionChange{event[3], handle, event[6], version2, key_size};
}

std::optional<HciEncryptionKeyRefresh> parse_encryption_key_refresh(
    std::span<const std::uint8_t> event) {
    validate_h4_event(event);
    if (event[1] != 0x30U) {
        return std::nullopt;
    }
    if (event.size() != 6U) {
        throw std::invalid_argument("HCI Encryption Key Refresh Complete event has wrong length");
    }

    const std::uint16_t handle = read_le16(event[4], event[5]);
    validate_handle(handle);
    return HciEncryptionKeyRefresh{event[3], handle};
}

std::vector<std::uint8_t> hci_set_data_length(std::uint16_t handle) {
    validate_handle(handle);
    auto cmd = begin_hci_command(0x2022U, 0x06U);
    append_le16(cmd, handle);
    append_le16(cmd, 0x00FBU);
    append_le16(cmd, 0x0848U);
    return cmd;
}

std::vector<std::uint8_t> hci_set_phy_2m(std::uint16_t handle) {
    validate_handle(handle);
    auto cmd = begin_hci_command(0x2032U, 0x07U);
    append_le16(cmd, handle);
    cmd.push_back(0x00U);
    cmd.push_back(0x02U);
    cmd.push_back(0x02U);
    append_le16(cmd, 0x0000U);
    return cmd;
}

std::vector<std::uint8_t> hci_set_random_address(std::span<const std::uint8_t, 6> address) {
    auto cmd = begin_hci_command(0x2005U, 0x06U);
    cmd.insert(cmd.end(), address.begin(), address.end());
    return cmd;
}

std::vector<std::uint8_t> hci_read_bd_addr() {
    return begin_hci_command(0x1009U, 0x00U);
}

std::vector<std::uint8_t> hci_le_create_connection(
    std::span<const std::uint8_t, 6> peer_address, std::uint8_t peer_address_type,
    std::uint8_t own_address_type) {
    validate_address_type(peer_address_type);
    validate_address_type(own_address_type);

    auto cmd = begin_hci_command(0x200DU, 0x19U);
    append_le16(cmd, 0x0060U);
    append_le16(cmd, 0x0060U);
    cmd.push_back(0x00U);
    cmd.push_back(peer_address_type);
    cmd.insert(cmd.end(), peer_address.begin(), peer_address.end());
    cmd.push_back(own_address_type);
    append_le16(cmd, 0x0018U);
    append_le16(cmd, 0x0028U);
    append_le16(cmd, 0x0000U);
    append_le16(cmd, 0x01F4U);
    append_le16(cmd, 0x0000U);
    append_le16(cmd, 0x0000U);
    return cmd;
}

std::vector<std::uint8_t> hci_le_set_scan_parameters(bool active, std::uint8_t own_address_type) {
    validate_address_type(own_address_type);

    auto cmd = begin_hci_command(0x200BU, 0x07U);
    cmd.push_back(active ? 0x01U : 0x00U);
    append_le16(cmd, 0x0060U);
    append_le16(cmd, 0x0060U);
    cmd.push_back(own_address_type);
    cmd.push_back(0x00U);
    return cmd;
}

std::vector<std::uint8_t> hci_le_set_scan_enable(bool enable, bool filter_duplicates) {
    auto cmd = begin_hci_command(0x200CU, 0x02U);
    cmd.push_back(enable ? 0x01U : 0x00U);
    cmd.push_back(filter_duplicates ? 0x01U : 0x00U);
    return cmd;
}

std::vector<std::uint8_t> hci_disconnect(std::uint16_t handle) {
    validate_handle(handle);
    auto cmd = begin_hci_command(0x0406U, 0x03U);
    append_le16(cmd, handle);
    cmd.push_back(0x13U);
    return cmd;
}

std::optional<HciCommandComplete> parse_hci_command_complete(
    std::span<const std::uint8_t> event) {
    validate_h4_event(event);
    if (event[1] != 0x0EU) {
        return std::nullopt;
    }
    if (event.size() < 7U) {
        throw std::invalid_argument("HCI Command Complete event too short");
    }

    HciCommandComplete result{};
    result.opcode = read_le16(event[4], event[5]);
    result.return_parameters.assign(event.begin() + 6, event.end());
    return result;
}

std::vector<std::uint8_t> hci_le_start_encryption(
    std::uint16_t handle, std::span<const std::uint8_t, 16> long_term_key) {
    validate_handle(handle);

    auto cmd = begin_hci_command(0x2019U, 0x1CU);
    append_le16(cmd, handle);
    cmd.insert(cmd.end(), 10U, 0x00U);  // 8-byte RAND=0 + 2-byte EDIV=0
    cmd.insert(cmd.end(), long_term_key.begin(), long_term_key.end());
    return cmd;
}

}  // namespace aw
