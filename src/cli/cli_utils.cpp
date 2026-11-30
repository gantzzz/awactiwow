#include "cli/cli_utils.hpp"

#include "aw/activation_proxy.hpp"
#include "aw/advertisement.hpp"
#include "aw/bond_store.hpp"
#include "aw/discovery.hpp"
#include "aw/hci.hpp"
#include "aw/hci_transport.hpp"
#include "aw/link_encryption.hpp"
#include "aw/mac_transport.hpp"
#include "aw/smp_crypto.hpp"

#include <pwd.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <limits>
#include <stdexcept>

#if defined(__linux__)
#include <openssl/rand.h>
#endif

#ifndef AW_VERSION
#define AW_VERSION "unknown"
#endif

namespace aw::cli {
namespace {

template <typename Int>
std::optional<Int> parse_unsigned_id(const char* text) {
    if (text == nullptr || *text == '\0') return std::nullopt;
    const std::string_view view(text);
    for (const char ch : view) {
        if (ch < '0' || ch > '9') return std::nullopt;
    }
    std::uint64_t parsed = 0;
    const auto [ptr, error] = std::from_chars(view.data(), view.data() + view.size(), parsed);
    if (error != std::errc{} || ptr != view.data() + view.size()) return std::nullopt;
    if (parsed > static_cast<std::uint64_t>(std::numeric_limits<Int>::max())) return std::nullopt;
    return static_cast<Int>(parsed);
}

void print_metadata(const aw::SetupAdvertisement& metadata) {
    std::cout << "model=" << metadata.product_type()
              << " watchOS=" << metadata.system_version[0] << '.'
              << metadata.system_version[1] << '.' << metadata.system_version[2]
              << " pairing-version=" << static_cast<unsigned>(metadata.pairing_version)
              << " strategy=" << static_cast<unsigned>(metadata.pairing_strategy) << '\n';
}

}  // namespace

std::optional<SudoIds> detect_sudo_ids() {
    if (::geteuid() != 0) return std::nullopt;
    const auto uid = parse_unsigned_id<uid_t>(std::getenv("SUDO_UID"));
    if (!uid || *uid == 0) return std::nullopt;
    gid_t gid = ::getegid();
    if (const auto parsed_gid = parse_unsigned_id<gid_t>(std::getenv("SUDO_GID"))) {
        gid = *parsed_gid;
    } else if (const struct passwd* pw = ::getpwuid(*uid); pw != nullptr) {
        gid = pw->pw_gid;
    }
    return SudoIds{*uid, gid};
}

void print_usage(std::ostream& out) {
    out << "awactiwow - experimental Apple Watch protocol toolkit\n"
        << "\nUsage:\n"
        << "  awactiwow status\n"
        << "  awactiwow decode-fe25 <hex-service-data>\n"
        << "  awactiwow test-https <https-url>\n"
        << "  awactiwow scan [--seconds <1-60>]\n"
        << "  awactiwow bond-info\n"
        << "  awactiwow resume [--adapter <0-15>]\n"
#if defined(__linux__)
        << "  awactiwow leconnect <AA:BB:CC:DD:EE:FF> [public|random] --adapter <0-15>\n"
        << "  awactiwow btcl <AA:BB:CC:DD:EE:FF> [public|random] --adapter <0-15>\n"
        << "  awactiwow control --adapter <0-15> [--enter-pin] [--resume] [--persistent] [--appstore[-add]]\n"
#endif
        << "  awactiwow transports\n"
        << "\nGlobal options:\n"
        << "  --control-socket <path>        Override the control-link UNIX socket path\n"
        << "  --control-socket-group <group> Grant <group> read/write access (0660) to the control socket\n"
        << "  --log-file <path>              Mirror stdout and stderr to <path> (mode 0600)\n"
        << "\nScan only reads advertisements.\n"
        << "control pairs, activates and completes setup on the connected watch.\n"
        << "Do not use this toolkit on a watch in use.\n";
}

std::optional<std::vector<std::uint8_t>> parse_hex(std::string_view input) {
    if (input.empty() || input.size() > 4096) return std::nullopt;
    std::vector<std::uint8_t> bytes;
    int high = -1;
    for (const char c : input) {
        if (c == ' ' || c == ':' || c == '-') continue;
        int nibble = -1;
        if (c >= '0' && c <= '9') nibble = c - '0';
        else if (c >= 'a' && c <= 'f') nibble = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') nibble = c - 'A' + 10;
        else return std::nullopt;
        if (high == -1) high = nibble;
        else {
            bytes.push_back(static_cast<std::uint8_t>((high << 4) | nibble));
            high = -1;
        }
    }
    if (high != -1 || bytes.empty()) return std::nullopt;
    return bytes;
}

std::string safe_text(std::string_view text) {
    std::string result;
    for (const unsigned char c : text) {
        if (result.size() >= 128) {
            result += "...";
            break;
        }
        result += (c >= 0x20 && c <= 0x7e) ? static_cast<char>(c) : '?';
    }
    return result;
}

std::string format_address(std::span<const std::uint8_t, 6> bytes) {
    std::string text;
    for (std::size_t index = 0; index < 6; ++index) {
        if (!text.empty()) text.push_back(':');
        char buffer[4];
        std::snprintf(buffer, sizeof(buffer), "%02X", bytes[5 - index]);
        text += buffer;
    }
    return text;
}

std::optional<std::array<std::uint8_t, 6>> parse_wire_address(std::string_view text) {
    std::array<std::uint8_t, 6> address{};
    std::size_t slot = 0;
    std::size_t at = 0;
    while (at < text.size() && slot < 6) {
        const auto separator = text.find(':', at);
        const auto end = separator == std::string_view::npos ? text.size() : separator;
        if (end - at != 2) return std::nullopt;
        const auto value = std::from_chars(text.data() + at, text.data() + end, address.at(slot), 16);
        if (value.ec != std::errc() || value.ptr != text.data() + end) return std::nullopt;
        ++slot;
        at = end + 1;
    }
    if (slot != 6 || at <= text.size()) return std::nullopt;
    std::reverse(address.begin(), address.end());
    return address;
}

std::optional<int> parse_int(std::string_view text, int low, int high) {
    int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value < low || value > high) {
        return std::nullopt;
    }
    return value;
}

int decode(std::string_view argument) {
    const auto bytes = parse_hex(argument);
    if (!bytes) {
        std::cerr << "Invalid hexadecimal input.\n";
        return 2;
    }
    const auto metadata = aw::parse_setup_advertisement(*bytes);
    if (!metadata) {
        std::cerr << "Input is not a recognized FE25 setup advertisement.\n";
        return 2;
    }
    print_metadata(*metadata);
    return 0;
}

int scan(int seconds) {
    const auto devices = aw::scan_for_devices(std::chrono::seconds(seconds));
    if (devices.empty()) {
        std::cout << "No FE25 setup candidates observed.\n";
        return 0;
    }
    for (const auto& device : devices) {
        std::cout << "id=" << safe_text(device.id);
        if (!device.name.empty()) std::cout << " name=" << safe_text(device.name);
        if (device.has_rssi) std::cout << " rssi=" << device.rssi;
        std::cout << ' ';
        const auto metadata = aw::parse_setup_advertisement(device.setup_data);
        if (metadata) print_metadata(*metadata);
        else std::cout << "FE25 service detected; setup metadata not available\n";
    }
    std::cout << "Discovery does not establish pairing or activation.\n";
    return 0;
}

int scan_command(int argc, char** argv) {
    int seconds = 10;
    if (argc == 4 && std::string_view(argv[2]) == "--seconds") {
        const auto parsed = parse_int(argv[3], 1, 60);
        if (!parsed) {
            std::cerr << "Scan duration must be an integer between 1 and 60 seconds.\n";
            return 2;
        }
        seconds = *parsed;
    } else if (argc != 2) {
        print_usage(std::cerr);
        return 2;
    }
    try {
        return scan(seconds);
    } catch (const std::exception& error) {
        std::cerr << "Discovery failed: " << safe_text(error.what()) << '\n';
        return 1;
    }
}

int test_https(std::string_view url) {
    aw::ActivationHttpRequest request;
    request.url = std::string(url);
    request.method = "GET";
    request.timeout_seconds = 30.0;
    const auto result = aw::execute_activation_https(request, aw::ActivationRequestKind::session);
    if (result.ok) {
        std::cout << "HTTPS OK status=" << result.status_code << " bodyBytes=" << result.body.size()
                  << " headersBytes=" << result.archived_headers.size() << "\n";
        return 0;
    }
    std::cerr << "HTTPS FAILED: " << result.error << "\n";
    return 1;
}

int show_status() {
#if defined(__APPLE__)
    constexpr std::string_view platform = "macOS (CoreBluetooth discovery)";
#elif defined(__linux__)
    constexpr std::string_view platform = "Linux (BlueZ discovery)";
#else
    constexpr std::string_view platform = "unsupported";
#endif
    std::cout << "Version: " << AW_VERSION << "\n"
              << "Platform: " << platform << "\n"
              << "Offline advertisement parser: implemented\n"
              << "Pairing and activation: verified on Raspberry Pi Zero 2 W with Watch7,18 / watchOS 26.2\n"
              << "Persistent reconnect and App Store account sync/sign-in: verified on the same hardware\n"
              << "Native notifications: verified through BulletinDistributor on the same hardware\n"
              << "macOS: passive CoreBluetooth discovery only; no raw HCI session\n"
              << "Hardware validation scope: one Watch model and software build\n";
    return 0;
}

int show_bond() {
    const char* bond_env = std::getenv("AW_BOND_FILE");
    const char* key_env = std::getenv("AW_BOND_KEY_FILE");
    const std::string bond_path = bond_env != nullptr ? bond_env : ".awactiwow-bond";
    const std::string key_path = key_env != nullptr ? key_env : ".awactiwow-bond-key";
    std::optional<aw::BondRecord> record;
    try {
        const auto key = aw::load_or_create_bond_key(key_path);
        record = aw::load_bond(bond_path, key);
    } catch (const std::exception& error) {
        std::cerr << "BOND UNREADABLE: " << safe_text(error.what()) << '\n';
        return 1;
    }
    if (!record) {
        std::cout << "No bond at " << bond_path << ".\n";
        return 1;
    }
    std::cout << "Bond record: " << bond_path << '\n'
              << "local address: " << format_address(record->local_address) << " (type "
              << static_cast<int>(record->local_address_type) << ")\n"
              << "peer connection address: " << format_address(record->peer_connection_address) << " (type "
              << static_cast<int>(record->peer_connection_address_type) << ")\n"
              << "peer identity address: " << format_address(record->peer_identity_address) << " (type "
              << static_cast<int>(record->peer_identity_address_type) << ")\n"
              << "encryption key size: " << static_cast<int>(record->encryption_key_size) << '\n'
              << "LTK: present (not printed)\n";
    return 0;
}

int show_transports() {
    const auto report = aw::inspect_mac_transports();
    std::cout << "built-in: refused\n" << report.builtin_refusal << '\n';
    if (report.usb_candidates.empty()) {
        std::cout << "external USB Bluetooth dongles: none visible\n";
    } else {
        std::cout << "external USB Bluetooth dongles (not opened):\n";
        for (const auto& candidate : report.usb_candidates) {
            std::cout << "vid=" << candidate.vendor << " pid=" << candidate.product << '\n';
        }
    }
    std::cout << "No controller was claimed and no device was opened.\n";
    return 0;
}

#if defined(__linux__)
std::array<std::uint8_t, 6> resolvable_private_address(const std::array<std::uint8_t, 16>& irk) {
    std::array<std::uint8_t, 3> prand{};
    if (RAND_bytes(prand.data(), 3) != 1) throw std::runtime_error("OS randomness is unavailable");
    prand[2] = static_cast<std::uint8_t>((prand[2] & 0x3fU) | 0x40U);
    const auto hash = aw::smp_crypto::ah(irk, prand);
    return {hash[0], hash[1], hash[2], prand[0], prand[1], prand[2]};
}
#endif

int bond_resume_command(int argc, char** argv) {
#if !defined(__linux__)
    (void)argc;
    (void)argv;
    std::cerr << "resume needs the Linux HCI user channel.\n";
    return 2;
#else
    std::uint16_t adapter_index = 0;
    if (argc == 4) {
        if (std::string_view(argv[2]) != "--adapter") {
            std::cerr << "Usage: awactiwow resume [--adapter <0-15>]\n";
            return 2;
        }
        const auto parsed = parse_int(argv[3], 0, 15);
        if (!parsed) {
            std::cerr << "Adapter index must be 0..15.\n";
            return 2;
        }
        adapter_index = static_cast<std::uint16_t>(*parsed);
    } else if (argc != 2) {
        std::cerr << "Usage: awactiwow resume [--adapter <0-15>]\n";
        return 2;
    }
    const char* bond_env = std::getenv("AW_BOND_FILE");
    const char* key_env = std::getenv("AW_BOND_KEY_FILE");
    const std::string bond_path = bond_env != nullptr ? bond_env : ".awactiwow-bond";
    const std::string key_path = key_env != nullptr ? key_env : ".awactiwow-bond-key";
    std::optional<aw::BondRecord> record;
    try {
        const auto key = aw::load_or_create_bond_key(key_path);
        record = aw::load_bond(bond_path, key);
    } catch (const std::exception& error) {
        std::cerr << "BOND UNREADABLE: " << safe_text(error.what()) << '\n';
        return 1;
    }
    if (!record) {
        std::cerr << "No bond at " << bond_path << "; a fresh pairing is required.\n";
        return 1;
    }
    std::cerr << "Bond loaded; resuming the encrypted link to "
              << format_address(record->peer_connection_address) << ".\n";
    try {
        auto transport = aw::LinuxHciTransport::open_user_channel(adapter_index);
        transport->send(std::vector<std::uint8_t>{0x01, 0x03, 0x0c, 0x00});  // HCI_Reset
        for (;;) {
            const auto event = transport->receive(std::chrono::seconds(3));
            if (!event) {
                std::cerr << "Reset timed out.\n";
                return 1;
            }
            const auto complete = aw::parse_hci_command_complete(*event);
            if (complete && complete->opcode == 0x0c03) break;
        }
        // The Watch rotates its resolvable private address, so the address
        // recorded at pairing time is stale on the next run. Resolve the live
        // one with the stored peer IRK before connecting.
        std::optional<std::array<std::uint8_t, 6>> target;
        std::uint8_t target_type = record->peer_connection_address_type;
        transport->send(aw::hci_le_set_scan_parameters(true, 0x00));
        transport->send(aw::hci_le_set_scan_enable(true, true));
        const auto scan_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(25);
        while (!target && std::chrono::steady_clock::now() < scan_deadline) {
            const auto event = transport->receive(std::chrono::seconds(5));
            if (!event || event->empty() || event->front() != 0x04) continue;
            const auto report = aw::parse_le_advertising_report(*event);
            if (!report) continue;
            if (report->address == record->peer_connection_address) {
                target = report->address;
                target_type = report->address_type;
                break;
            }
            if (report->address_type != 0x01) continue;
            if ((report->address[5] & 0xc0U) != 0x40U) continue;
            const std::array<std::uint8_t, 3> prand{report->address[3], report->address[4], report->address[5]};
            const std::array<std::uint8_t, 3> hash{report->address[0], report->address[1], report->address[2]};
            if (aw::smp_crypto::ah(record->peer_identity_resolving_key, prand) == hash) {
                target = report->address;
                target_type = report->address_type;
            }
        }
        transport->send(aw::hci_le_set_scan_enable(false, false));
        if (!target) {
            std::cerr << "The bonded peer did not advertise within 25 s; wake the watch and retry.\n";
            return 1;
        }
        std::cerr << "Resolved the live address " << format_address(*target) << "; connecting.\n";
        const auto local_rpa = resolvable_private_address(record->local_identity_resolving_key);
        transport->send(aw::hci_set_random_address(local_rpa));
        transport->send(aw::hci_le_create_connection(*target, target_type, 0x01));
        std::optional<std::uint16_t> handle;
        const auto connect_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (!handle && std::chrono::steady_clock::now() < connect_deadline) {
            const auto event = transport->receive(std::chrono::seconds(5));
            if (!event) break;
            if (const auto connection = aw::parse_le_connection_complete(*event)) {
                std::cout << "LE connection established: handle 0x" << std::hex << connection->handle << std::dec
                          << '\n';
                handle = connection->handle;
            }
        }
        if (!handle) {
            std::cerr << "No LE connection to the bonded peer within 20 s.\n";
            return 1;
        }
        aw::LeLinkEncryption encryption;
        transport->send(encryption.start(*handle, record->long_term_key));
        const auto encrypt_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!encryption.encrypted() && std::chrono::steady_clock::now() < encrypt_deadline) {
            const auto event = transport->receive(std::chrono::seconds(5));
            if (!event) break;
            encryption.observe(*event);
        }
        if (!encryption.encrypted()) {
            std::cerr << "The stored LTK did not encrypt the link; the peer wants a fresh pairing.\n";
            transport->send(aw::hci_disconnect(*handle));
            return 1;
        }
        std::cout << "RESUME OK: the stored bond encrypted the link without a PIN.\n";
        transport->send(aw::hci_disconnect(*handle));
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Resume failed: " << safe_text(error.what()) << '\n';
        return 1;
    }
#endif
}

}  // namespace aw::cli
