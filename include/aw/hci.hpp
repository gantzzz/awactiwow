#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aw {

struct LeConnectionComplete {
    std::uint16_t handle;
    bool enhanced;
};

// One LE Advertising Report payload (LE meta-event subevent 0x02). The
// address is in controller wire order (least significant byte first).
struct LeAdvertisingReport {
    std::uint8_t event_type = 0;
    std::uint8_t address_type = 0;
    std::array<std::uint8_t, 6> address{};
    std::int8_t rssi = 0;
    std::vector<std::uint8_t> data;
};

[[nodiscard]] std::optional<LeAdvertisingReport> parse_le_advertising_report(
    std::span<const std::uint8_t> event);

// Input is one H4-framed HCI event. Failed or malformed connection events are
// rejected; unrelated events return nullopt. This parser does not open an HCI
// socket or operate a controller.
[[nodiscard]] std::optional<LeConnectionComplete> parse_le_connection_complete(
    std::span<const std::uint8_t> event);

struct HciCommandComplete {
    std::uint16_t opcode = 0;
    std::vector<std::uint8_t> return_parameters;
};

struct HciCommandStatus {
    std::uint16_t opcode;
    std::uint8_t status;
    std::uint8_t command_credits;
};

struct HciDisconnectionComplete {
    std::uint8_t status;
    std::uint16_t handle;
    std::uint8_t reason;
};

struct HciEncryptionChange {
    std::uint8_t status;
    std::uint16_t handle;
    std::uint8_t enabled;
    bool version2;
    std::uint8_t key_size;
};

struct HciEncryptionKeyRefresh {
    std::uint8_t status;
    std::uint16_t handle;
};

// Unrelated events return nullopt. A matching event with a bad length or
// handle throws. None of these functions opens a socket or touches a controller.
[[nodiscard]] std::optional<HciCommandStatus> parse_hci_command_status(
    std::span<const std::uint8_t> event);
[[nodiscard]] std::optional<HciDisconnectionComplete> parse_disconnection_complete(
    std::span<const std::uint8_t> event);
[[nodiscard]] std::optional<HciEncryptionChange> parse_encryption_change(
    std::span<const std::uint8_t> event);
[[nodiscard]] std::optional<HciEncryptionKeyRefresh> parse_encryption_key_refresh(
    std::span<const std::uint8_t> event);

// Output includes the H4 command indicator. The caller must acquire an
// authorized controller transport; no such transport is implemented yet.
[[nodiscard]] std::vector<std::uint8_t> hci_set_data_length(std::uint16_t handle);
[[nodiscard]] std::vector<std::uint8_t> hci_set_phy_2m(std::uint16_t handle);
[[nodiscard]] std::vector<std::uint8_t> hci_set_random_address(std::span<const std::uint8_t, 6> address);

// Read BD_ADDR (0x1009). The command complete carries the controller address
// in wire order (least significant byte first).
[[nodiscard]] std::vector<std::uint8_t> hci_read_bd_addr();

// LE Create Connection (0x200D) and Disconnect (0x0406) with the exact live
// reference parameters: scan interval/window 0x0060, connection interval
// 0x0018..0x0028, latency 0, supervision timeout 0x01F4. The address is in
// wire order (least significant byte first).
[[nodiscard]] std::vector<std::uint8_t> hci_le_create_connection(
    std::span<const std::uint8_t, 6> peer_address, std::uint8_t peer_address_type,
    std::uint8_t own_address_type);
// LE Set Scan Parameters (0x200B) and LE Set Scan Enable (0x200C). Scanning
// happens on the same user channel that then issues Create Connection, so the
// controller is never handed back to BlueZ between discovery and connect.
[[nodiscard]] std::vector<std::uint8_t> hci_le_set_scan_parameters(bool active, std::uint8_t own_address_type);
[[nodiscard]] std::vector<std::uint8_t> hci_le_set_scan_enable(bool enable, bool filter_duplicates);
[[nodiscard]] std::vector<std::uint8_t> hci_disconnect(std::uint16_t handle);
[[nodiscard]] std::optional<HciCommandComplete> parse_hci_command_complete(
    std::span<const std::uint8_t> event);

// LE Secure Connections: Random Number and EDIV are zero. The 16 key bytes are
// copied in SMP order. Opcode 0x2019.
[[nodiscard]] std::vector<std::uint8_t> hci_le_start_encryption(
    std::uint16_t handle, std::span<const std::uint8_t, 16> long_term_key);

}  // namespace aw
