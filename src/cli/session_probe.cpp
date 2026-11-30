#include "cli/session_probe.hpp"

#include "aw/acl.hpp"
#include "aw/activation_archive.hpp"
#include "aw/activation_proxy.hpp"
#include "aw/app_store_accounts.hpp"
#include "aw/app_store_budget.hpp"
#include "aw/bond_record.hpp"
#include "aw/bond_store.hpp"
#include "aw/encrypted_key_id.hpp"
#include "aw/ertm_session.hpp"
#include "aw/framing.hpp"
#include "aw/h4_link.hpp"
#include "aw/hci.hpp"
#include "aw/hci_transport.hpp"
#include "aw/ids_control.hpp"
#include "aw/ids_device_info.hpp"
#include "aw/ids_policy.hpp"
#include "aw/ids_socket_pair.hpp"
#include "aw/ids_socket_pair_messages.hpp"
#include "aw/ike.hpp"
#include "aw/ike_auth.hpp"
#include "aw/ike_channel.hpp"
#include "aw/ike_keys.hpp"
#include "aw/ike_pairing_engine.hpp"
#include "aw/ipv6_tcp.hpp"
#include "aw/ipv6_tcp_stream.hpp"
#include "aw/link_director.hpp"
#include "aw/link_encryption.hpp"
#include "aw/locale_archive.hpp"
#include "aw/mlkem768.hpp"
#include "aw/nano_setup.hpp"
#include "aw/network_relay.hpp"
#include "aw/nr_link_bootstrap.hpp"
#include "aw/nw_service_connector.hpp"
#include "aw/nwsc_handshake.hpp"
#include "aw/oob.hpp"
#include "aw/ordinary_esp.hpp"
#include "aw/ordinary_ike.hpp"
#include "aw/paired_sync.hpp"
#include "aw/pairing_notify.hpp"
#include "aw/pairing_record.hpp"
#include "aw/pbbridge.hpp"
#include "aw/registry_class_d.hpp"
#include "aw/registry_properties.hpp"
#include "aw/setup_cursor.hpp"
#include "aw/setup_steps.hpp"
#include "aw/smp.hpp"
#include "aw/smp_crypto.hpp"
#include "aw/smp_session.hpp"
#include "aw/timesync.hpp"
#include "cli/cli_utils.hpp"
#include "cli/control_link.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace aw::cli {

namespace {

// ---------------------------------------------------------------------------
// 1. Common Clocks, Crypto, Path & Stale-Flow Utilities
// ---------------------------------------------------------------------------

constexpr std::uint64_t kErtmRetransmitIntervalMs = 1000;
constexpr std::uint64_t kTcpRetransmitIntervalMs = 3000;
constexpr std::uint64_t kStaleResetRateLimitMs = 500;
constexpr std::uint64_t kReactiveRstWindowMs = 6000;
constexpr std::size_t kReactiveRstWindowCap = 4;
constexpr std::size_t kEarlyNanoBufferCap = 128;
constexpr std::size_t kTcpRetransmitScanLimit = 4;
constexpr std::uint64_t kStaleResetPendingLimit = 4;
constexpr std::uint64_t kStaleResetOutstandingLimit = 8;

constexpr std::uint8_t kBtClTimeSyncRequestOpcode = 0x70;
constexpr std::uint8_t kBtClTimeSyncInfoOpcode = 0x71;
constexpr std::uint8_t kBtClTimeSyncCorrectionOpcode = 0x72;

constexpr std::uint8_t kIkeExchangeSaInit = 34;
constexpr std::uint8_t kIkeExchangeAuth = 35;
constexpr std::uint8_t kIkeExchangeInformational = 37;
constexpr std::uint8_t kIkeExchangeIntermediate = 43;
constexpr std::uint8_t kIkeFlagInitiator = 0x08;
constexpr std::uint8_t kIkeFlagResponse = 0x20;
constexpr std::uint8_t kIkePayloadSa = 33;
constexpr std::uint8_t kIkePayloadKe = 34;
constexpr std::uint8_t kIkePayloadIdi = 35;
constexpr std::uint8_t kIkePayloadIdr = 36;
constexpr std::uint8_t kIkePayloadAuth = 39;
constexpr std::uint8_t kIkePayloadNotify = 41;
constexpr std::uint8_t kIkePayloadTsi = 44;
constexpr std::uint8_t kIkePayloadTsr = 45;
constexpr std::uint8_t kIkePayloadCp = 47;

constexpr double kAppleEpochOffsetSeconds = 978307200.0;
constexpr std::string_view kClassDServiceId = "com.apple.networkrelay.companionlink.classD";
constexpr std::string_view kClassCServiceId = "com.apple.networkrelay.companionlink.classC";
constexpr std::array<std::uint8_t, 12> kEd25519AuthHeader = {
    0x0e, 0x00, 0x00, 0x00, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70};

[[nodiscard]] std::uint64_t now_ms() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

[[nodiscard]] std::int64_t unix_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] std::int64_t unix_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] std::int64_t steady_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] double apple_reference_seconds() noexcept {
    const double unix_sec =
        static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count()) /
        1'000'000.0;
    return unix_sec - kAppleEpochOffsetSeconds;
}

[[nodiscard]] std::int16_t local_utc_offset_minutes() noexcept {
    const std::time_t now = std::time(nullptr);
    std::tm local_tm{};
    std::tm utc_tm{};
    if (localtime_r(&now, &local_tm) == nullptr || gmtime_r(&now, &utc_tm) == nullptr) {
        return 0;
    }
    utc_tm.tm_isdst = 0;
    local_tm.tm_isdst = 0;
    const std::time_t local_as_utc = timegm(&local_tm);
    const std::time_t utc_epoch = timegm(&utc_tm);
    if (local_as_utc == static_cast<std::time_t>(-1) || utc_epoch == static_cast<std::time_t>(-1)) {
        return 0;
    }
    return static_cast<std::int16_t>((local_as_utc - utc_epoch) / 60);
}

[[nodiscard]] std::string host_time_zone() {
    if (const char* tz = std::getenv("TZ"); tz != nullptr && *tz != '\0') {
        std::string_view sv(tz);
        if (sv.starts_with(':')) {
            sv.remove_prefix(1);
        }
        if (const auto pos = sv.find("zoneinfo/"); pos != std::string_view::npos) {
            return std::string(sv.substr(pos + 9));
        }
        if (sv.find('/') != std::string_view::npos) {
            return std::string(sv);
        }
    }
    std::array<char, 512> buf{};
    const ssize_t n = ::readlink("/etc/localtime", buf.data(), buf.size() - 1);
    if (n > 0) {
        std::string_view link(buf.data(), static_cast<std::size_t>(n));
        if (const auto pos = link.find("zoneinfo/"); pos != std::string_view::npos) {
            return std::string(link.substr(pos + 9));
        }
    }
    std::ifstream tz_file("/etc/timezone");
    if (tz_file.is_open()) {
        std::string line;
        if (std::getline(tz_file, line) && !line.empty()) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
                line.pop_back();
            }
            if (!line.empty()) {
                return line;
            }
        }
    }
    return "UTC";
}

[[nodiscard]] std::string env_or_default(const char* name, std::string_view fallback) {
    if (const char* val = std::getenv(name); val != nullptr && *val != '\0') {
        return std::string(val);
    }
    return std::string(fallback);
}

[[nodiscard]] std::uint64_t env_u64_or_default(const char* name, std::uint64_t fallback) {
    if (const char* val = std::getenv(name); val != nullptr && *val != '\0') {
        char* end = nullptr;
        const unsigned long long parsed = std::strtoull(val, &end, 10);
        if (end != val && *end == '\0') {
            return static_cast<std::uint64_t>(parsed);
        }
    }
    return fallback;
}

void cleanse(std::span<std::uint8_t> bytes) noexcept {
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
    }
}

void fill_random_bytes(std::span<std::uint8_t> out) {
    if (out.empty()) {
        return;
    }
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
}

[[nodiscard]] std::uint32_t random_u32() {
    std::array<std::uint8_t, 4> bytes{};
    fill_random_bytes(bytes);
    return (static_cast<std::uint32_t>(bytes[0]) << 24U) |
           (static_cast<std::uint32_t>(bytes[1]) << 16U) |
           (static_cast<std::uint32_t>(bytes[2]) << 8U) |
           static_cast<std::uint32_t>(bytes[3]);
}

[[nodiscard]] std::array<std::uint8_t, 4> random_nonzero_spi() {
    std::array<std::uint8_t, 4> spi{};
    do {
        fill_random_bytes(spi);
    } while (!spi_nonzero(spi));
    return spi;
}

[[nodiscard]] std::string random_uuid_v4() {
    std::array<std::uint8_t, 16> raw{};
    fill_random_bytes(raw);
    raw[6] = static_cast<std::uint8_t>((raw[6] & 0x0fU) | 0x40U);
    raw[8] = static_cast<std::uint8_t>((raw[8] & 0x3fU) | 0x80U);
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        out.push_back(kHex[(raw[i] >> 4U) & 0x0fU]);
        out.push_back(kHex[raw[i] & 0x0fU]);
    }
    return out;
}

[[nodiscard]] std::array<std::uint8_t, 32> sha256_concat(std::string_view label,
                                                         std::span<const std::uint8_t> data) {
    std::array<std::uint8_t, 32> digest{};
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    struct Guard {
        EVP_MD_CTX* c;
        ~Guard() { EVP_MD_CTX_free(c); }
    } guard{ctx};
    unsigned int out_len = 0;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, label.data(), label.size()) != 1 ||
        EVP_DigestUpdate(ctx, data.data(), data.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, digest.data(), &out_len) != 1 ||
        out_len != digest.size()) {
        throw std::runtime_error("EVP SHA-256 digest failed");
    }
    return digest;
}

struct X448KeyPair {
    std::array<std::uint8_t, 56> priv{};
    std::array<std::uint8_t, 56> pub{};
    ~X448KeyPair() { cleanse(priv); }
};

struct X25519KeyPair {
    std::array<std::uint8_t, 32> priv{};
    std::array<std::uint8_t, 32> pub{};
    ~X25519KeyPair() { cleanse(priv); }
};

template <std::size_t N>
void generate_raw_keypair(int nid, std::array<std::uint8_t, N>& priv, std::array<std::uint8_t, N>& pub) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(nid, nullptr);
    if (ctx == nullptr) {
        throw std::runtime_error("EVP_PKEY_CTX_new_id failed");
    }
    struct CtxGuard {
        EVP_PKEY_CTX* c;
        ~CtxGuard() { EVP_PKEY_CTX_free(c); }
    } ctx_guard{ctx};
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &raw_pkey) != 1 || raw_pkey == nullptr) {
        throw std::runtime_error("EVP_PKEY_keygen failed");
    }
    struct KeyGuard {
        EVP_PKEY* k;
        ~KeyGuard() { EVP_PKEY_free(k); }
    } key_guard{raw_pkey};
    std::size_t priv_len = N;
    std::size_t pub_len = N;
    if (EVP_PKEY_get_raw_private_key(raw_pkey, priv.data(), &priv_len) != 1 || priv_len != N ||
        EVP_PKEY_get_raw_public_key(raw_pkey, pub.data(), &pub_len) != 1 || pub_len != N) {
        throw std::runtime_error("EVP_PKEY raw export failed");
    }
}

[[nodiscard]] X448KeyPair generate_x448_keypair() {
    X448KeyPair kp;
    generate_raw_keypair(EVP_PKEY_X448, kp.priv, kp.pub);
    return kp;
}

[[nodiscard]] X25519KeyPair generate_x25519_keypair() {
    X25519KeyPair kp;
    generate_raw_keypair(EVP_PKEY_X25519, kp.priv, kp.pub);
    return kp;
}

void append_u16_le(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xffU));
}

void append_u64_le(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((v >> (i * 8)) & 0xffU));
    }
}

[[nodiscard]] std::uint16_t read_u16_be(std::span<const std::uint8_t> b) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(b[0]) << 8U) | b[1]);
}

[[nodiscard]] std::uint32_t read_u32_be(std::span<const std::uint8_t> b) noexcept {
    return (static_cast<std::uint32_t>(b[0]) << 24U) |
           (static_cast<std::uint32_t>(b[1]) << 16U) |
           (static_cast<std::uint32_t>(b[2]) << 8U) |
           static_cast<std::uint32_t>(b[3]);
}

[[nodiscard]] bool looks_like_raw_ike(std::span<const std::uint8_t> sdu) noexcept {
    if (sdu.size() < 28) {
        return false;
    }
    const std::uint8_t version = sdu[17];
    const std::uint8_t exchange = sdu[18];
    const std::uint32_t len = read_u32_be(sdu.subspan(24, 4));
    return version == 0x20 && len == sdu.size() &&
           (exchange == kIkeExchangeSaInit || exchange == kIkeExchangeAuth ||
            exchange == kIkeExchangeInformational || exchange == kIkeExchangeIntermediate);
}

[[nodiscard]] std::span<const std::uint8_t> as_bytes(std::string_view sv) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size()};
}

[[nodiscard]] std::array<std::uint8_t, 6> make_rpa_from_irk(
    const std::array<std::uint8_t, 16>& irk) {
#if defined(__linux__)
    return resolvable_private_address(irk);
#else
    std::array<std::uint8_t, 3> prand{};
    fill_random_bytes(prand);
    prand[2] = static_cast<std::uint8_t>((prand[2] & 0x3fU) | 0x40U);
    const auto hash = aw::smp_crypto::ah(irk, prand);
    return {hash[0], hash[1], hash[2], prand[0], prand[1], prand[2]};
#endif
}

// ---------------------------------------------------------------------------
// 2. Stale-Flow Persistence & RFC 5961 Helper
// ---------------------------------------------------------------------------

struct StaleFlowEntry {
    bool class_c = false;
    std::uint16_t local_port = 0;
    std::uint16_t remote_port = 0;
    std::array<std::uint8_t, 16> local_ip{};
    std::array<std::uint8_t, 16> remote_ip{};
    std::uint32_t peer_ack = 0;
    std::uint32_t peer_seq = 0;
    std::int64_t peer_tsval = -1;
};

[[nodiscard]] std::uint64_t stale_flow_key(bool class_c, std::uint16_t local_port,
                                           std::uint16_t remote_port) noexcept {
    return (static_cast<std::uint64_t>(class_c ? 1U : 0U) << 32U) |
           (static_cast<std::uint64_t>(local_port) << 16U) |
           static_cast<std::uint64_t>(remote_port);
}

class StaleFlowStore {
public:
    explicit StaleFlowStore(std::string path) : path_(std::move(path)) {}

    void load(std::map<std::uint64_t, StaleFlowEntry>& seeded,
              std::map<std::uint64_t, StaleFlowEntry>& live) const {
        std::ifstream in(path_);
        if (!in.is_open()) {
            return;
        }
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty() || line[0] == '#') {
                continue;
            }
            std::istringstream iss(line);
            StaleFlowEntry entry;
            int cc = 0;
            std::string lip_hex;
            std::string rip_hex;
            if (!(iss >> cc >> entry.local_port >> entry.remote_port >> lip_hex >> rip_hex >>
                  entry.peer_ack >> entry.peer_seq >> entry.peer_tsval)) {
                continue;
            }
            entry.class_c = (cc != 0);
            std::vector<std::uint8_t> lip_bytes;
            std::vector<std::uint8_t> rip_bytes;
            if (!control_parse_hex(lip_hex, lip_bytes) || lip_bytes.size() != 16 ||
                !control_parse_hex(rip_hex, rip_bytes) || rip_bytes.size() != 16) {
                continue;
            }
            std::copy_n(lip_bytes.begin(), 16, entry.local_ip.begin());
            std::copy_n(rip_bytes.begin(), 16, entry.remote_ip.begin());
            const std::uint64_t key = stale_flow_key(entry.class_c, entry.local_port, entry.remote_port);
            seeded[key] = entry;
            live[key] = entry;
        }
    }

    void save(const std::map<std::uint64_t, StaleFlowEntry>& entries) const {
        const std::string tmp = path_ + ".tmp";
        {
            std::ofstream out(tmp, std::ios::trunc);
            if (!out.is_open()) {
                return;
            }
            for (const auto& [key, entry] : entries) {
                (void)key;
                out << (entry.class_c ? 1 : 0) << ' '
                    << entry.local_port << ' '
                    << entry.remote_port << ' '
                    << control_hex(entry.local_ip) << ' '
                    << control_hex(entry.remote_ip) << ' '
                    << entry.peer_ack << ' '
                    << entry.peer_seq << ' '
                    << entry.peer_tsval << '\n';
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp, path_, ec);
    }

private:
    std::string path_;
};

[[nodiscard]] std::vector<std::uint8_t> encode_tcp_ts_option(std::uint32_t tsval, std::uint32_t tsecr) {
    return {
        0x01, 0x01, 0x08, 0x0a,
        static_cast<std::uint8_t>((tsval >> 24U) & 0xffU),
        static_cast<std::uint8_t>((tsval >> 16U) & 0xffU),
        static_cast<std::uint8_t>((tsval >> 8U) & 0xffU),
        static_cast<std::uint8_t>(tsval & 0xffU),
        static_cast<std::uint8_t>((tsecr >> 24U) & 0xffU),
        static_cast<std::uint8_t>((tsecr >> 16U) & 0xffU),
        static_cast<std::uint8_t>((tsecr >> 8U) & 0xffU),
        static_cast<std::uint8_t>(tsecr & 0xffU),
    };
}

// ---------------------------------------------------------------------------
// 3. HCI Link & CompanionLink (BT_CL) Transport Session
// ---------------------------------------------------------------------------

class HciLinkSession {
public:
    HciLinkSession(std::uint16_t adapter_index, std::array<std::uint8_t, 6> peer_addr,
                   std::uint8_t peer_type, std::unique_ptr<LinuxHciTransport> preopened)
        : adapter_index_(adapter_index),
          peer_addr_(peer_addr),
          peer_type_(peer_type),
          transport_(std::move(preopened)) {}

    bool open_and_connect(bool resume_encrypted, const BondRecord* resume_bond,
                          std::uint8_t& out_peer_bt_cl_version) {
        if (!transport_) {
            transport_ = LinuxHciTransport::open_user_channel(adapter_index_);
            transport_->send(std::array<std::uint8_t, 4>{0x01, 0x03, 0x0c, 0x00});
            if (!wait_command_complete(0x0c03, std::chrono::seconds(3), nullptr)) {
                std::cerr << "FAIL: HCI_Reset did not complete cleanly.\n";
                return false;
            }
        }

        host_identity_ = load_or_create_host_identity();
        const auto local_addr = resume_encrypted
                                    ? make_rpa_from_irk(resume_bond->local_identity_resolving_key)
                                    : host_identity_.address;
        transport_->send(hci_set_random_address(local_addr));
        if (!wait_command_complete(0x2005, std::chrono::seconds(2), nullptr)) {
            std::cerr << "FAIL: LE Set Random Address failed.\n";
            return false;
        }

        transport_->send(hci_le_create_connection(peer_addr_, peer_type_, 0x01));
        if (!wait_le_connection()) {
            return false;
        }

        link_ = std::make_unique<H4Link>(handle_);

        if (resume_encrypted) {
            if (!encrypt_resumed_link(resume_bond->long_term_key)) {
                disconnect();
                return false;
            }
            std::cout << "RESUME: the stored bond encrypted the link without a PIN.\n";
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(120));
        transport_->send(hci_set_data_length(handle_));
        std::vector<std::uint8_t> dl_ret;
        const bool dl_ok = wait_command_complete(0x2022, std::chrono::seconds(1), &dl_ret);
        const bool wide_acl = dl_ok && !dl_ret.empty() && dl_ret[0] == 0x00;
        acl_mtu_ = wide_acl ? 251 : 27;
        transport_->send(hci_set_phy_2m(handle_));

        if (!handshake_bt_cl(out_peer_bt_cl_version)) {
            disconnect();
            return false;
        }
        return true;
    }

    void disconnect() {
        if (!connected_ || !transport_) {
            return;
        }
        connected_ = false;
        if (peer_disconnected_) {
            std::cout << "Disconnected (the peer already closed the LE link).\n";
            g_peer_closed_the_link = true;
            return;
        }
        try {
            transport_->send(hci_disconnect(handle_));
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (std::chrono::steady_clock::now() < deadline) {
                auto pkt = transport_->receive(std::chrono::milliseconds(200));
                if (!pkt || pkt->empty() || (*pkt)[0] != 0x04) {
                    continue;
                }
                if (auto dc = parse_disconnection_complete(*pkt)) {
                    if ((dc->handle & kAclHandleMask) == (handle_ & kAclHandleMask)) {
                        break;
                    }
                }
            }
        } catch (const std::exception&) {
        }
    }

    void send_raw_h4(std::span<const std::uint8_t> packet) {
        if (transport_ && !peer_disconnected_) {
            transport_->send(packet);
        }
    }

    void send_l2cap(std::uint16_t cid, std::span<const std::uint8_t> payload) {
        if (peer_disconnected_ || !link_ || !transport_) {
            return;
        }
        auto frags = link_->send_l2cap(cid, payload, acl_mtu_);
        for (auto& frag : frags) {
            transport_->send(frag);
            cleanse(frag);
        }
    }

    void send_att_reply(std::span<const std::uint8_t> request) {
        auto reply = att_reply(request);
        if (!reply.empty()) {
            send_l2cap(0x0004, reply);
        }
    }

    void send_bt_cl_pdu(std::uint8_t peer_version, std::uint8_t opcode,
                        std::span<const std::uint8_t> payload) {
        auto pdu = encode_companionlink_pdu(peer_version, opcode, payload);
        send_l2cap(kCompanionLinkSignalingCid, pdu);
    }

    void send_time_sync(std::uint8_t peer_version) {
        const std::uint64_t u_ns = static_cast<std::uint64_t>(unix_ns());
        const std::uint64_t s_ns = static_cast<std::uint64_t>(steady_ns());
        const std::int16_t utc_off = local_utc_offset_minutes();

        std::vector<std::uint8_t> info;
        info.reserve(18);
        append_u64_le(info, u_ns);
        append_u64_le(info, s_ns);
        append_u16_le(info, static_cast<std::uint16_t>(utc_off));
        send_bt_cl_pdu(peer_version, kBtClTimeSyncInfoOpcode, info);

        std::vector<std::uint8_t> corr(16, 0);
        for (int i = 0; i < 8; ++i) {
            corr[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((s_ns >> (i * 8)) & 0xffU);
        }
        corr[8] = 1;
        corr[12] = 1;
        send_bt_cl_pdu(peer_version, kBtClTimeSyncCorrectionOpcode, corr);
    }

    void answer_service_removed(std::uint8_t peer_version, std::span<const std::uint8_t> payload) {
        const std::uint16_t service_id = decode_companionlink_service_removed(payload);
        auto conf = encode_companionlink_remove_confirmation(service_id, 0);
        send_bt_cl_pdu(peer_version, kCompanionLinkRemoveConfirmationOpcode, conf);
    }

    void handle_normal_signaling(std::uint8_t peer_version, const CompanionLinkPdu& pdu) {
        if (pdu.opcode == kCompanionLinkServiceRemovedOpcode) {
            const std::uint16_t service_id = decode_companionlink_service_removed(pdu.payload);
            if (service_id == 0x0001) {
                auto conf = encode_companionlink_remove_confirmation(0x0001, 0);
                send_bt_cl_pdu(peer_version, kCompanionLinkRemoveConfirmationOpcode, conf);
            } else {
                std::cout << "BT_CL SERVICE_REMOVED unexpected service_id=0x"
                          << std::hex << service_id << std::dec << "\n";
            }
        } else if (pdu.opcode == kBtClTimeSyncRequestOpcode) {
            send_time_sync(peer_version);
        } else if (pdu.opcode == kCompanionLinkRemoveConfirmationOpcode) {
            const auto conf = decode_companionlink_remove_confirmation(pdu.payload);
            std::cout << "BT_CL REMOVE_CONFIRMATION service_id=0x" << std::hex << conf.service_id
                      << " status=" << std::dec << static_cast<int>(conf.status) << "\n";
        }
    }

    [[nodiscard]] std::optional<CompanionLinkPdu> await_signaling_opcode(
        std::uint8_t peer_version, std::uint8_t target_opcode, std::chrono::milliseconds timeout,
        const std::function<bool(const CompanionLinkPdu&)>& on_other_cl = {}) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline && !peer_disconnected_) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            auto pkt = receive_slice(std::min(rem, std::chrono::milliseconds(200)));
            if (!pkt) {
                continue;
            }
            const auto accepted = link_->accept(*pkt);
            if (accepted.event) {
                observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            const auto& pdu = *accepted.pdu;
            if (pdu.cid == 0x0004) {
                send_att_reply(pdu.payload);
            } else if (pdu.cid == kSmpFixedChannel) {
                log_smp_failure_if_any(pdu.payload);
            } else if (pdu.cid == kCompanionLinkSignalingCid) {
                const auto cl = decode_companionlink_pdu(peer_version, pdu.payload);
                if (cl.opcode == target_opcode) {
                    return cl;
                }
                if (on_other_cl && on_other_cl(cl)) {
                    return cl;
                }
                handle_normal_signaling(peer_version, cl);
            } else {
                log_unhandled_cid(pdu.cid, pdu.payload);
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::vector<std::uint8_t>> receive_slice(std::chrono::milliseconds timeout) {
        return transport_->receive(timeout);
    }

    void observe_hci_event(std::span<const std::uint8_t> event) {
        if (auto dc = parse_disconnection_complete(event)) {
            if ((dc->handle & kAclHandleMask) == (handle_ & kAclHandleMask)) {
                std::cout << "WATCH LINK CLOSED: HCI Disconnection Complete reason=0x"
                          << std::hex << std::setw(2) << std::setfill('0')
                          << static_cast<unsigned>(dc->reason) << std::dec << "\n";
                peer_disconnected_ = true;
            }
        }
    }

    void log_smp_failure_if_any(std::span<const std::uint8_t> payload) const {
        if (!payload.empty() && payload[0] == BluetoothSmpCodec::pairing_failed_opcode) {
            try {
                const std::uint8_t reason = BluetoothSmpCodec::parse_pairing_failure(payload);
                std::cerr << "SMP Pairing Failed: reason=0x" << std::hex << static_cast<unsigned>(reason)
                          << std::dec << " (" << BluetoothSmpCodec::pairing_failure_reason_name(reason)
                          << ")\n";
            } catch (const std::exception&) {
                std::cerr << "SMP Pairing Failed (malformed payload)\n";
            }
        }
    }

    [[nodiscard]] H4Link& link() noexcept { return *link_; }
    [[nodiscard]] std::uint16_t handle() const noexcept { return handle_; }
    [[nodiscard]] std::size_t acl_mtu() const noexcept { return acl_mtu_; }
    [[nodiscard]] const HostIdentity& host_identity() const noexcept { return host_identity_; }
    [[nodiscard]] bool peer_disconnected() const noexcept { return peer_disconnected_; }

private:
    bool wait_command_complete(std::uint16_t expected_opcode, std::chrono::milliseconds timeout,
                               std::vector<std::uint8_t>* out_params) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            auto pkt = transport_->receive(std::min(rem, std::chrono::milliseconds(200)));
            if (!pkt || pkt->empty() || (*pkt)[0] != 0x04) {
                continue;
            }
            if (auto cc = parse_hci_command_complete(*pkt)) {
                if (cc->opcode == expected_opcode) {
                    if (out_params != nullptr) {
                        *out_params = cc->return_parameters;
                    }
                    return !cc->return_parameters.empty() && cc->return_parameters[0] == 0x00;
                }
            }
        }
        return false;
    }

    bool wait_le_connection() {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (std::chrono::steady_clock::now() < deadline) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            auto pkt = transport_->receive(std::min(rem, std::chrono::milliseconds(250)));
            if (!pkt || pkt->empty() || (*pkt)[0] != 0x04) {
                continue;
            }
            if (auto cc = parse_hci_command_complete(*pkt)) {
                if (cc->opcode == 0x200d && !cc->return_parameters.empty() && cc->return_parameters[0] != 0x00) {
                    std::cerr << "FAIL: LE Create Connection command complete status=0x"
                              << std::hex << static_cast<unsigned>(cc->return_parameters[0]) << std::dec << "\n";
                    return false;
                }
            }
            if (auto cs = parse_hci_command_status(*pkt)) {
                if (cs->opcode == 0x200d && cs->status != 0x00) {
                    std::cerr << "FAIL: LE Create Connection command status=0x"
                              << std::hex << static_cast<unsigned>(cs->status) << std::dec << "\n";
                    return false;
                }
            }
            if (auto conn = parse_le_connection_complete(*pkt)) {
                handle_ = conn->handle;
                connected_ = true;
                std::cout << "LE connection established: handle 0x" << std::hex << handle_ << std::dec
                          << (conn->enhanced ? " (enhanced)" : "") << "\n";
                return true;
            }
        }
        std::cerr << "FAIL: LE connection timed out.\n";
        return false;
    }

    bool encrypt_resumed_link(std::span<const std::uint8_t, 16> ltk) {
        LeLinkEncryption enc;
        transport_->send(enc.start(handle_, ltk));
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (std::chrono::steady_clock::now() < deadline) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            auto pkt = transport_->receive(std::min<std::chrono::milliseconds>(rem, std::chrono::seconds(5)));
            if (!pkt || pkt->empty() || (*pkt)[0] != 0x04) {
                continue;
            }
            if (auto dc = parse_disconnection_complete(*pkt)) {
                if ((dc->handle & kAclHandleMask) == (handle_ & kAclHandleMask)) {
                    peer_disconnected_ = true;
                    return false;
                }
            }
            try {
                enc.observe(*pkt);
            } catch (const std::exception& e) {
                std::cerr << "RESUME: link encryption failed: " << e.what() << "\n";
                return false;
            }
            if (enc.phase() == LeLinkPhase::Failed) {
                return false;
            }
            if (enc.encrypted()) {
                return true;
            }
        }
        std::cerr << "RESUME: link encryption timed out.\n";
        return false;
    }

    bool handshake_bt_cl(std::uint8_t& out_version) {
        auto ver_pdu = encode_companionlink_version_info(kCompanionLinkCurrentVersion, 0x1521);
        send_l2cap(kCompanionLinkSignalingCid, ver_pdu);
        auto cl = await_signaling_opcode(kCompanionLinkCurrentVersion, kCompanionLinkVersionInfoOpcode,
                                         std::chrono::seconds(8));
        if (!cl) {
            std::cerr << "FAIL: BT_CL version handshake timed out.\n";
            return false;
        }
        const auto info = decode_companionlink_version_info(
            encode_companionlink_pdu(kCompanionLinkCurrentVersion, cl->opcode, cl->payload));
        if (info.version == 0 || info.version > 0x40) {
            std::cerr << "FAIL: invalid BT_CL version " << static_cast<int>(info.version) << "\n";
            return false;
        }
        out_version = info.version;
        std::cout << "BT_CL version " << static_cast<int>(info.version)
                  << " features 0x" << std::hex << info.features << std::dec << "\n";
        return true;
    }

    std::uint16_t adapter_index_ = 0;
    std::array<std::uint8_t, 6> peer_addr_{};
    std::uint8_t peer_type_ = 0;
    std::unique_ptr<LinuxHciTransport> transport_;
    HostIdentity host_identity_{};
    std::uint16_t handle_ = 0;
    bool connected_ = false;
    bool peer_disconnected_ = false;
    std::size_t acl_mtu_ = 27;
    std::unique_ptr<H4Link> link_;
};

// ---------------------------------------------------------------------------
// 4. Pairing Stage (terminusPairing, uIKE Control/PIN, Private Notifies, SMP)
// ---------------------------------------------------------------------------

struct PairedIdentityBundle {
    std::unique_ptr<LocalPairingMaterial> local_material;
    std::vector<std::uint8_t> peer_class_d_keys;
    std::vector<std::uint8_t> peer_class_c_keys;
    std::vector<std::uint8_t> peer_identity;
};

class PairingStage {
public:
    PairingStage(HciLinkSession& hci, std::uint8_t peer_bt_cl_version,
                 std::array<std::uint8_t, 6> peer_addr, std::uint8_t peer_type)
        : hci_(hci),
          peer_bt_cl_version_(peer_bt_cl_version),
          peer_addr_(peer_addr),
          peer_type_(peer_type) {}

    // Returns -1 to continue to Phase 2, or final exit code (0, 1, 130).
    int run(const std::array<std::uint8_t, 12>* setup_binding, bool enter_pin,
            PairedIdentityBundle& out_bundle, SetupCursor& cursor,
            std::chrono::steady_clock::time_point& out_bond_epoch) {
        if (!open_pairing_channel()) {
            return 1;
        }
        if (setup_binding == nullptr) {
            return 0;
        }

        ErtmSession pipe(kCompanionLinkTerminusPairingCid, pairing_remote_cid_, false);
        auto engine = IkePairingEngine::create(*setup_binding);
        send_pipe_sdu(pipe, engine->start());
        std::cout << "IKE control SA started.\n";

        const int pin_rc = run_control_and_pin_loop(pipe, *engine, enter_pin);
        if (pin_rc != 0) {
            return pin_rc;
        }
        if (!enter_pin && engine->stage() == IkePairingStage::PinRequired) {
            std::cout << "PIN required. Read the six digits on the watch; this probe does not use them.\n";
            return 0;
        }
        if (engine->stage() != IkePairingStage::PinAuthenticated) {
            return 1;
        }

        if (!run_private_notifies_and_oob(pipe, *engine)) {
            return 1;
        }
        if (!run_smp_and_persist(pipe, *engine, out_bundle, out_bond_epoch)) {
            return 1;
        }
        cursor = record_smp_bond(cursor);

        const std::uint64_t post_bond_ms = env_u64_or_default("AW_POST_BOND_LISTEN_MS", 0);
        if (post_bond_ms > 0 && !listen_silently(std::chrono::milliseconds(post_bond_ms))) {
            return 1;
        }
        return -1;
    }

private:
    bool open_pairing_channel() {
        CompanionLinkServiceRecord rec;
        rec.service_id = 1;
        rec.service_type = 1;
        rec.flags = 1;
        static constexpr std::string_view kName = "com.apple.terminusPairing";
        rec.name.assign(kName.begin(), kName.end());
        rec.name.push_back(0);

        const std::array<CompanionLinkServiceRecord, 1> records{rec};
        hci_.send_bt_cl_pdu(peer_bt_cl_version_, kCompanionLinkRemoteServicesOpcode,
                            encode_companionlink_remote_services(records));

        auto common = hci_.await_signaling_opcode(peer_bt_cl_version_, kCompanionLinkCommonServicesOpcode,
                                                  std::chrono::seconds(8));
        if (!common || peer_bt_cl_version_ < kCompanionLinkWideLengthVersion) {
            std::cerr << "FAIL: terminusPairing COMMON_SERVICES failed or peer version < 8.\n";
            return false;
        }
        const auto ids = decode_companionlink_common_services(common->payload);
        if (std::find(ids.begin(), ids.end(), std::uint16_t{1}) == ids.end()) {
            std::cerr << "FAIL: Watch did not offer terminusPairing service 1.\n";
            return false;
        }

        hci_.send_l2cap(kCompanionLinkSignalingCid,
                        encode_companionlink_create_channel(kCompanionLinkTerminusPairingCid, 1));
        auto accept_pdu = hci_.await_signaling_opcode(peer_bt_cl_version_, kCompanionLinkAcceptChannelOpcode,
                                                      std::chrono::seconds(8));
        if (!accept_pdu) {
            std::cerr << "FAIL: terminusPairing ACCEPT_CHANNEL timed out.\n";
            return false;
        }
        const auto accept = decode_companionlink_accept_channel(
            encode_companionlink_pdu(peer_bt_cl_version_, accept_pdu->opcode, accept_pdu->payload));
        if (accept.status != 0) {
            std::cerr << "FAIL: terminusPairing ACCEPT_CHANNEL status=" << static_cast<int>(accept.status) << "\n";
            return false;
        }
        pairing_remote_cid_ = accept.remote_cid;
        return true;
    }

    void send_pipe_sdu(ErtmSession& pipe, std::span<const std::uint8_t> sdu) {
        if (pipe.can_send_now()) {
            auto frame = pipe.send_information(sdu, now_ms());
            hci_.send_l2cap(pairing_remote_cid_, frame);
            cleanse(frame);
        } else if (!pipe.enqueue_pending(sdu)) {
            throw std::runtime_error("Pairing ERTM pending queue full");
        }
    }

    void pump_pipe(ErtmSession& pipe) {
        const std::uint64_t t = now_ms();
        for (auto& frame : pipe.pump_pending(t)) {
            hci_.send_l2cap(pairing_remote_cid_, frame);
            cleanse(frame);
        }
        for (auto& frame : pipe.timeout_retransmit(t)) {
            hci_.send_l2cap(pairing_remote_cid_, frame);
            cleanse(frame);
        }
        for (auto& frame : pipe.pump_pending(t)) {
            hci_.send_l2cap(pairing_remote_cid_, frame);
            cleanse(frame);
        }
    }

    void deliver_pairing_ertm(ErtmSession& pipe, IkePairingEngine& engine, std::span<const std::uint8_t> payload) {
        try {
            auto res = pipe.accept(payload);
            for (auto& out : res.outbound_frames) {
                hci_.send_l2cap(pairing_remote_cid_, out);
                cleanse(out);
            }
            const std::uint8_t tx_before = pipe.next_tx_sequence();
            for (auto& sdu : res.delivered_sdu) {
                try {
                    auto replies = engine.receive(sdu);
                    for (auto& rep : replies) {
                        send_pipe_sdu(pipe, rep);
                        cleanse(rep);
                    }
                } catch (const std::exception& e) {
                    std::cerr << "WARN: pairing IKE receive ignored: " << e.what() << "\n";
                }
                cleanse(sdu);
            }
            pump_pipe(pipe);
            if (res.acknowledgement_recommended && pipe.next_tx_sequence() == tx_before) {
                hci_.send_l2cap(pairing_remote_cid_, pipe.build_receiver_ready());
            }
        } catch (const std::exception& e) {
            std::cerr << "WARN: pairing ERTM frame ignored: " << e.what() << "\n";
        }
    }

    int run_control_and_pin_loop(ErtmSession& pipe, IkePairingEngine& engine, bool enter_pin) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(10);
        auto last_progress_log = std::chrono::steady_clock::now();
        std::unique_ptr<LocalPinEntry> pin_entry;
        bool pin_sent = false;
        const auto target_stage = enter_pin ? IkePairingStage::PinAuthenticated : IkePairingStage::PinRequired;

        while (std::chrono::steady_clock::now() < deadline && !hci_.peer_disconnected()) {
            const auto now = std::chrono::steady_clock::now();
            if (now - last_progress_log >= std::chrono::seconds(5)) {
                std::cout << "PAIRING PROGRESS: stage=" << static_cast<int>(engine.stage())
                          << " outstanding=" << pipe.outstanding_count() << "\n";
                last_progress_log = now;
            }

            if (enter_pin && !pin_sent && engine.stage() == IkePairingStage::PinRequired) {
                if (!pin_entry) {
                    pin_entry = std::make_unique<LocalPinEntry>();
                    deadline = now + std::chrono::minutes(10);
                    std::cout << "PIN required. Type the six digits on this terminal and press Enter. "
                                 "They are not echoed or written down.\n";
                }
                if (pin_entry->cancelled()) {
                    pin_entry->wipe();
                    return 130;
                }
                if (pin_entry->poll()) {
                    auto challenge = engine.prepare_pin();
                    (void)challenge;
                    auto pin_req = engine.finish_pin_derivation(pin_entry->digits());
                    pin_entry->wipe();
                    pin_entry.reset();
                    send_pipe_sdu(pipe, pin_req);
                    cleanse(pin_req);
                    pin_sent = true;
                    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(90);
                } else if (pin_entry->take_rejection()) {
                    std::cout << "Need exactly six digits.\n";
                }
            }

            if (engine.stage() == target_stage) {
                return 0;
            }

            pump_pipe(pipe);
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(200));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            const auto& l2 = *accepted.pdu;
            if (l2.cid == 0x0004) {
                hci_.send_att_reply(l2.payload);
            } else if (l2.cid == kCompanionLinkSignalingCid) {
                hci_.handle_normal_signaling(peer_bt_cl_version_,
                                             decode_companionlink_pdu(peer_bt_cl_version_, l2.payload));
            } else if (l2.cid == kCompanionLinkTerminusPairingCid) {
                deliver_pairing_ertm(pipe, engine, l2.payload);
            } else {
                log_unhandled_cid(l2.cid, l2.payload);
            }
            if (engine.stage() == target_stage) {
                return 0;
            }
        }
        return engine.stage() == target_stage ? 0 : 1;
    }

    bool run_private_notifies_and_oob(ErtmSession& pipe, IkePairingEngine& engine) {
        auto frames = engine.begin_private_notifies();
        for (auto& f : frames) {
            send_pipe_sdu(pipe, f);
            cleanse(f);
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(45);
        while (std::chrono::steady_clock::now() < deadline && !hci_.peer_disconnected()) {
            if (engine.stage() == IkePairingStage::PrivateNotifiesExchanged) {
                break;
            }
            pump_pipe(pipe);
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(200));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            const auto& l2 = *accepted.pdu;
            if (l2.cid == 0x0004) {
                hci_.send_att_reply(l2.payload);
            } else if (l2.cid == kCompanionLinkSignalingCid) {
                hci_.handle_normal_signaling(peer_bt_cl_version_,
                                             decode_companionlink_pdu(peer_bt_cl_version_, l2.payload));
            } else if (l2.cid == kCompanionLinkTerminusPairingCid) {
                deliver_pairing_ertm(pipe, engine, l2.payload);
            }
        }
        if (engine.stage() != IkePairingStage::PrivateNotifiesExchanged) {
            std::cerr << "FAIL: private notifies did not complete.\n";
            return false;
        }

        const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (std::chrono::steady_clock::now() < drain_deadline && !hci_.peer_disconnected() &&
               (pipe.outstanding_count() > 0 || pipe.pending_count() > 0)) {
            pump_pipe(pipe);
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(100));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (accepted.pdu && accepted.pdu->cid == kCompanionLinkTerminusPairingCid) {
                deliver_pairing_ertm(pipe, engine, accepted.pdu->payload);
            }
        }

        auto oob_frames = engine.resend_pairing_oob();
        for (auto& f : oob_frames) {
            send_pipe_sdu(pipe, f);
            cleanse(f);
        }
        const auto oob_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (std::chrono::steady_clock::now() < oob_deadline && !hci_.peer_disconnected() &&
               !engine.oob_resend_acked()) {
            pump_pipe(pipe);
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(100));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            if (accepted.pdu->cid == 0x0004) {
                hci_.send_att_reply(accepted.pdu->payload);
            } else if (accepted.pdu->cid == kCompanionLinkTerminusPairingCid) {
                deliver_pairing_ertm(pipe, engine, accepted.pdu->payload);
            }
        }
        if (engine.oob_resend_acked()) {
            std::cout << "PAIRING OOB RESEND ACK PASS.\n";
        } else {
            std::cout << "PAIRING OOB RESEND ACK MISSING (continuing).\n";
        }

        const std::uint64_t pre_delay_ms = env_u64_or_default("AW_SMP_PRE_DELAY_MS", 5000);
        const auto pre_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(pre_delay_ms);
        while (std::chrono::steady_clock::now() < pre_deadline && !hci_.peer_disconnected()) {
            pump_pipe(pipe);
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(100));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            if (accepted.pdu->cid == 0x0004) {
                hci_.send_att_reply(accepted.pdu->payload);
            } else if (accepted.pdu->cid == kCompanionLinkSignalingCid) {
                hci_.handle_normal_signaling(peer_bt_cl_version_,
                                             decode_companionlink_pdu(peer_bt_cl_version_, accepted.pdu->payload));
            } else if (accepted.pdu->cid == kCompanionLinkTerminusPairingCid) {
                deliver_pairing_ertm(pipe, engine, accepted.pdu->payload);
            }
        }
        return !hci_.peer_disconnected();
    }

    bool run_smp_and_persist(ErtmSession& pipe, IkePairingEngine& engine,
                             PairedIdentityBundle& out_bundle,
                             std::chrono::steady_clock::time_point& out_bond_epoch) {
        const auto* raw_oob = engine.peer_bluetooth_oob();
        auto* local_mat = engine.local_pairing_material();
        if (raw_oob == nullptr || local_mat == nullptr ||
            engine.peer_class_d_keys() == nullptr ||
            engine.peer_class_c_keys() == nullptr ||
            engine.peer_identity() == nullptr) {
            std::cerr << "FAIL: missing pairing material for SMP.\n";
            return false;
        }

        auto parsed_oob = AppleLeScOobData::parse(*raw_oob);
        auto rand_vec = parsed_oob->randomizer_for_android();
        auto conf_vec = parsed_oob->confirmation_for_android();
        parsed_oob->destroy();

        AppleLeScOobData::Value peer_rand{};
        AppleLeScOobData::Value peer_conf{};
        std::copy_n(rand_vec.begin(), peer_rand.size(), peer_rand.begin());
        std::copy_n(conf_vec.begin(), peer_conf.size(), peer_conf.begin());
        cleanse(rand_vec);
        cleanse(conf_vec);

        SmpSession::LocalIdentity local_id{};
        local_id.address_type = 1;
        local_id.address = hci_.host_identity().address;
        local_id.identity_resolving_key = hci_.host_identity().irk;

        auto smp = SmpSession::create(local_mat->take_oob_key(), local_mat->local_oob_randomizer(),
                                      peer_rand, peer_conf, local_id, peer_type_, peer_addr_);
        cleanse(peer_rand);
        cleanse(peer_conf);

        auto req = smp->pairing_request();
        hci_.send_l2cap(kSmpFixedChannel, req);
        cleanse(req);

        bool encryption_started = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(180);
        while (std::chrono::steady_clock::now() < deadline && !smp->bonded() && !hci_.peer_disconnected()) {
            pump_pipe(pipe);
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(200));
            if (!pkt) {
                continue;
            }
            if (!pkt->empty() && (*pkt)[0] == 0x04) {
                hci_.observe_hci_event(*pkt);
                if (hci_.peer_disconnected()) {
                    return false;
                }
                if (smp->stage() == SmpStage::AwaitingLinkEncryption) {
                    smp->observe_controller(*pkt);
                }
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            const auto& l2 = *accepted.pdu;
            if (l2.cid == 0x0004) {
                hci_.send_att_reply(l2.payload);
            } else if (l2.cid == kCompanionLinkSignalingCid) {
                hci_.handle_normal_signaling(peer_bt_cl_version_,
                                             decode_companionlink_pdu(peer_bt_cl_version_, l2.payload));
            } else if (l2.cid == kCompanionLinkTerminusPairingCid) {
                deliver_pairing_ertm(pipe, engine, l2.payload);
            } else if (l2.cid == kSmpFixedChannel) {
                if (l2.payload.empty()) {
                    continue;
                }
                const std::uint8_t op = l2.payload[0];
                if (op == BluetoothSmpCodec::security_request_opcode) {
                    continue;
                }
                if (op == BluetoothSmpCodec::pairing_failed_opcode) {
                    hci_.log_smp_failure_if_any(l2.payload);
                    return false;
                }
                auto replies = smp->handle(l2.payload);
                for (auto& rep : replies) {
                    hci_.send_l2cap(kSmpFixedChannel, rep);
                    cleanse(rep);
                }
                if (smp->stage() == SmpStage::AwaitingLinkEncryption && !encryption_started) {
                    encryption_started = true;
                    auto cmd = smp->start_link_encryption(hci_.handle());
                    hci_.send_raw_h4(cmd);
                    cleanse(cmd);
                }
            } else {
                log_unhandled_cid(l2.cid, l2.payload);
            }
        }
        if (!smp->bonded()) {
            std::cerr << "FAIL: SMP LE SC bonding did not complete.\n";
            return false;
        }

        out_bond_epoch = std::chrono::steady_clock::now();

        const auto snap = local_mat->snapshot();
        out_bundle.local_material = LocalPairingMaterial::restore(snap);
        out_bundle.peer_class_d_keys = *engine.peer_class_d_keys();
        out_bundle.peer_class_c_keys = *engine.peer_class_c_keys();
        out_bundle.peer_identity = *engine.peer_identity();

        persist_bond_and_pairing(*smp, snap, out_bundle);
        return true;
    }

    void persist_bond_and_pairing(const SmpSession& smp, const LocalPairingMaterial::Snapshot& snap,
                                  const PairedIdentityBundle& bundle) const {
        const std::string bond_path = env_or_default("AW_BOND_FILE", ".awactiwow-bond");
        const std::string key_path = env_or_default("AW_BOND_KEY_FILE", ".awactiwow-bond-key");
        try {
            const BondStoreKey store_key = load_or_create_bond_key(key_path);
            BondRecord bond;
            bond.local_address_type = 1;
            bond.local_address = hci_.host_identity().address;
            bond.peer_connection_address_type = peer_type_;
            bond.peer_connection_address = peer_addr_;
            bond.peer_identity_address_type = smp.bond().peer_identity_address_type;
            bond.peer_identity_address = smp.bond().peer_identity_address;
            bond.long_term_key = smp.bond().long_term_key;
            bond.local_identity_resolving_key = hci_.host_identity().irk;
            bond.peer_identity_resolving_key = smp.bond().peer_identity_resolving_key;
            bond.encryption_key_size = smp.bond().encryption_key_size;
            save_bond(bond_path, store_key, bond);

            PairingRecord prec;
            prec.material = snap;
            prec.peer_class_d_keys = bundle.peer_class_d_keys;
            prec.peer_class_c_keys = bundle.peer_class_c_keys;
            prec.peer_identity = bundle.peer_identity;
            save_pairing_record(bond_path + ".pairing", store_key, prec);
        } catch (const std::exception& e) {
            std::cerr << "WARN: failed to persist bond/pairing record: " << e.what() << "\n";
        }
    }

    bool listen_silently(std::chrono::milliseconds duration) {
        const auto deadline = std::chrono::steady_clock::now() + duration;
        while (std::chrono::steady_clock::now() < deadline && !hci_.peer_disconnected()) {
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(150));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (accepted.pdu) {
                if (accepted.pdu->cid == 0x0004) {
                    hci_.send_att_reply(accepted.pdu->payload);
                } else if (accepted.pdu->cid == kCompanionLinkSignalingCid) {
                    hci_.handle_normal_signaling(
                        peer_bt_cl_version_,
                        decode_companionlink_pdu(peer_bt_cl_version_, accepted.pdu->payload));
                }
            }
        }
        return !hci_.peer_disconnected();
    }

    HciLinkSession& hci_;
    std::uint8_t peer_bt_cl_version_ = 0;
    std::array<std::uint8_t, 6> peer_addr_{};
    std::uint8_t peer_type_ = 0;
    std::uint16_t pairing_remote_cid_ = 0;
};

// ---------------------------------------------------------------------------
// 5. Ordinary Link Engine (terminusLink, NRLink Prelude, ERTM Window, IKEv2, ESP)
// ---------------------------------------------------------------------------

struct Ipv6Quartet {
    std::array<std::uint8_t, 16> init_d{};
    std::array<std::uint8_t, 16> resp_d{};
    std::array<std::uint8_t, 16> init_c{};
    std::array<std::uint8_t, 16> resp_c{};
};

struct OrdinarySaState {
    bool class_c = false;
    RelayRole role = RelayRole::initiator;
    bool sa_init_done = false;
    bool intermediate_done = false;
    bool established = false;
    std::array<std::uint8_t, 8> spi_i{};
    std::array<std::uint8_t, 8> spi_r{};
    std::array<std::uint8_t, 32> nonce_i{};
    std::array<std::uint8_t, 32> nonce_r{};
    std::array<std::uint8_t, 4> child_spi_i{};
    std::array<std::uint8_t, 4> child_spi_r{};
    std::vector<std::uint8_t> sa_init_i_packet;
    std::vector<std::uint8_t> sa_init_r_packet;
    X448KeyPair x448{};
    mlkem768::PrivateKey kem;
    std::unique_ptr<IkeSaKeys> keys;
    IkeSaKeys::DigestKey sk_pi_init{};
    IkeSaKeys::DigestKey sk_pr_init{};
    IkeAuthDigest int_auth_i{};
    IkeAuthDigest int_auth_r{};
    std::unique_ptr<IkeProtectedChannel> channel;
    std::optional<OrdinaryChildKeys> child_keys;
    std::array<std::uint32_t, 4> esp_seq{0, 0x40000000U, 0x80000000U, 0xC0000000U};
};

struct ParsedIkeNotify {
    std::uint16_t type = 0;
    std::span<const std::uint8_t> data;
};

[[nodiscard]] std::optional<ParsedIkeNotify> parse_ike_notify_body(std::span<const std::uint8_t> body) {
    if (body.size() < 4) {
        return std::nullopt;
    }
    const std::size_t spi_len = body[1];
    if (4 + spi_len > body.size()) {
        return std::nullopt;
    }
    return ParsedIkeNotify{
        read_u16_be(body.subspan(2, 2)),
        body.subspan(4 + spi_len),
    };
}

[[nodiscard]] bool verify_ed25519_auth_payload(std::span<const std::uint8_t> auth_body,
                                               std::span<const std::uint8_t, 32> peer_ed25519_pub,
                                               std::span<const std::uint8_t> signed_octets) {
    if (auth_body.size() != kEd25519AuthHeader.size() + 64) {
        return false;
    }
    if (!std::equal(kEd25519AuthHeader.begin(), kEd25519AuthHeader.end(), auth_body.begin())) {
        return false;
    }
    std::array<std::uint8_t, 64> sig{};
    std::copy_n(auth_body.begin() + static_cast<std::ptrdiff_t>(kEd25519AuthHeader.size()), 64, sig.begin());
    return verify_ordinary_ed25519(peer_ed25519_pub, signed_octets, sig);
}

[[nodiscard]] std::array<std::uint8_t, 32> extract_ed25519_pub_from_keys(
    std::span<const std::uint8_t> peer_keys_tlv) {
    if (peer_keys_tlv.size() < 35 || peer_keys_tlv[0] != 1 || peer_keys_tlv[1] != 0 || peer_keys_tlv[2] != 32) {
        throw std::runtime_error("Invalid peer Class-C/D public key TLV");
    }
    std::array<std::uint8_t, 32> pub{};
    std::copy_n(peer_keys_tlv.begin() + 3, 32, pub.begin());
    return pub;
}

class OrdinaryLinkEngine {
public:
    OrdinaryLinkEngine(HciLinkSession& hci, std::uint8_t peer_bt_cl_version,
                       const PairedIdentityBundle& bundle, bool resume_encrypted)
        : hci_(hci),
          peer_bt_cl_version_(peer_bt_cl_version),
          bundle_(bundle),
          resume_encrypted_(resume_encrypted) {}

    bool open_normal_pipe_and_prelude(SetupCursor& cursor) {
        auto handoff = BtClNormalLinkHandoff::begin(peer_bt_cl_version_, true);
        hci_.send_bt_cl_pdu(peer_bt_cl_version_, kCompanionLinkServiceAddedOpcode,
                            decode_companionlink_pdu(peer_bt_cl_version_, handoff.advertise()).payload);

        std::optional<std::vector<std::uint8_t>> create_channel_pdu;
        auto on_other = [&](const CompanionLinkPdu& pdu) -> bool {
            if (pdu.opcode != kCompanionLinkServiceAddedOpcode &&
                pdu.opcode != kCompanionLinkRemoteServicesOpcode) {
                return false;
            }
            std::vector<std::uint16_t> ids;
            if (pdu.opcode == kCompanionLinkServiceAddedOpcode) {
                const auto rec = decode_companionlink_service_added(pdu.payload);
                ids.push_back(rec.service_id);
            } else {
                for (const auto& rec : decode_companionlink_remote_services(pdu.payload)) {
                    ids.push_back(rec.service_id);
                }
            }
            auto common_payload = encode_companionlink_common_services(ids);
            hci_.send_bt_cl_pdu(peer_bt_cl_version_, kCompanionLinkCommonServicesOpcode, common_payload);
            auto synthetic = encode_companionlink_pdu(
                peer_bt_cl_version_, kCompanionLinkCommonServicesOpcode, common_payload);
            try {
                create_channel_pdu = handoff.accept_common_services(synthetic);
                return true;
            } catch (const std::exception&) {
                return false;
            }
        };

        auto common = hci_.await_signaling_opcode(
            peer_bt_cl_version_, kCompanionLinkCommonServicesOpcode, std::chrono::seconds(10), on_other);
        if (!common) {
            std::cerr << "FAIL: terminusLink COMMON_SERVICES timed out.\n";
            return false;
        }
        if (!create_channel_pdu) {
            auto full_common = encode_companionlink_pdu(
                peer_bt_cl_version_, kCompanionLinkCommonServicesOpcode, common->payload);
            create_channel_pdu = handoff.accept_common_services(full_common);
        }

        hci_.send_l2cap(kCompanionLinkSignalingCid, *create_channel_pdu);
        hci_.send_time_sync(peer_bt_cl_version_);

        auto accept_pdu = hci_.await_signaling_opcode(
            peer_bt_cl_version_, kCompanionLinkAcceptChannelOpcode, std::chrono::seconds(10));
        if (!accept_pdu) {
            std::cerr << "FAIL: terminusLink ACCEPT_CHANNEL timed out.\n";
            return false;
        }
        auto full_accept = encode_companionlink_pdu(
            peer_bt_cl_version_, kCompanionLinkAcceptChannelOpcode, accept_pdu->payload);
        handoff.accept_channel(full_accept);
        normal_remote_cid_ = handoff.responder_local_cid();
        std::cout << "NORMAL PIPE OPEN: localCID=0x" << std::hex << kCompanionLinkTerminusLinkCid
                  << " remoteCID=0x" << normal_remote_cid_ << std::dec << " ERTM=true FCS=false.\n";

        auto bootstrap = resume_encrypted_
                             ? NrLinkPipeBootstrap::begin_paired(std::move(handoff), RelayRole::initiator,
                                                                 NrLinkPairingState::has_completed_pairing)
                             : NrLinkPipeBootstrap::begin(std::move(handoff));
        hci_.send_l2cap(normal_remote_cid_, bootstrap.build_outbound_prelude_frame());

        bool prelude_negotiated = false;
        RelayRole local_role = RelayRole::none;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (std::chrono::steady_clock::now() < deadline && !prelude_negotiated && !hci_.peer_disconnected()) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            auto pkt = hci_.receive_slice(std::min(rem, std::chrono::milliseconds(200)));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            const auto& l2 = *accepted.pdu;
            if (l2.cid == 0x0004) {
                hci_.send_att_reply(l2.payload);
            } else if (l2.cid == kCompanionLinkSignalingCid) {
                hci_.handle_normal_signaling(peer_bt_cl_version_,
                                             decode_companionlink_pdu(peer_bt_cl_version_, l2.payload));
            } else if (l2.cid == kCompanionLinkTerminusLinkCid) {
                if (l2.payload.empty()) {
                    continue;
                }
                if ((l2.payload[0] & 0x01U) != 0) {
                    auto res = bootstrap.accept_peer_control_frame(l2.payload);
                    for (auto& out : res.outbound_frames) {
                        hci_.send_l2cap(normal_remote_cid_, out);
                    }
                } else {
                    const auto neg = bootstrap.accept_inbound_prelude_frame(l2.payload);
                    local_role = neg.local_role;
                    prelude_negotiated = true;
                }
            } else {
                log_unhandled_cid(l2.cid, l2.payload);
            }
        }
        if (!prelude_negotiated) {
            std::cerr << "FAIL: NRLink prelude did not negotiate.\n";
            return false;
        }

        hci_.send_l2cap(normal_remote_cid_, bootstrap.build_remote_prelude_acknowledgement_frame());
        auto handoff_res = bootstrap.detach();
        ordinary_local_prelude_ = handoff_res.local_prelude();
        ordinary_transport_ = handoff_res.take_transport();
        std::cout << "NORMAL PRELUDE PASS: ordinary role="
                  << (local_role == RelayRole::initiator ? "initiator" : "responder") << "\n";

        if (resume_encrypted_) {
            cursor.state = SetupState::stock_encrypted_reconnect;
        }
        cursor = negotiate_network_relay_prelude(cursor, local_role);
        relay_decoder_ = std::make_unique<NetworkRelayDecoder>();
        return true;
    }

    void ordinary_send(std::span<const std::uint8_t> sdu) {
        if (!ordinary_transport_ || hci_.peer_disconnected()) {
            return;
        }
        if (ordinary_transport_->can_send_now()) {
            auto frame = ordinary_transport_->send_information(sdu, now_ms());
            hci_.send_l2cap(normal_remote_cid_, frame);
            cleanse(frame);
        } else if (!ordinary_transport_->enqueue_pending(sdu)) {
            throw std::runtime_error("Ordinary ERTM pending queue full");
        }
    }

    void ordinary_send_control(std::span<const std::uint8_t> sdu) {
        if (!ordinary_transport_ || hci_.peer_disconnected()) {
            return;
        }
        if (ordinary_transport_->can_send_now()) {
            auto frame = ordinary_transport_->send_information(sdu, now_ms());
            hci_.send_l2cap(normal_remote_cid_, frame);
            cleanse(frame);
        } else if (!ordinary_transport_->enqueue_priority(sdu)) {
            throw std::runtime_error("Ordinary ERTM priority queue full");
        }
    }

    void pump_ordinary() {
        if (!ordinary_transport_ || hci_.peer_disconnected()) {
            return;
        }
        const std::uint64_t now = now_ms();
        const std::size_t outstanding = ordinary_transport_->outstanding_count();
        if (ertm_peer_is_silent(now, last_ordinary_inbound_ms_, outstanding)) {
            if (now - last_silence_log_ms_ >= kErtmSilenceHoldMs) {
                std::cout << "ERTM RX SUP: silent for "
                          << ((now - last_ordinary_inbound_ms_) / 1000)
                          << " s; holding retransmits (outstanding=" << outstanding
                          << " pending=" << ordinary_transport_->pending_count() << ").\n";
                last_silence_log_ms_ = now;
            }
            return;
        }

        if (ordinary_transport_->expire_peer_busy(now)) {
            std::cout << "ERTM: cleared expired Watch RNR peer-busy latch.\n";
        }

        const auto oldest = ordinary_transport_->oldest_unacknowledged_sequence();
        if (oldest != last_oldest_seq_) {
            last_oldest_seq_ = oldest;
            last_ertm_retransmit_ms_ = now;
        }

        for (auto& frame : ordinary_transport_->pump_pending(now)) {
            hci_.send_l2cap(normal_remote_cid_, frame);
            cleanse(frame);
        }

        bool retransmitted = false;
        if (oldest.has_value() && (now - last_ertm_retransmit_ms_) >= kErtmRetransmitIntervalMs) {
            auto rex = ordinary_transport_->timeout_retransmit(now);
            if (!rex.empty()) {
                retransmitted = true;
                last_ertm_retransmit_ms_ = now;
                for (auto& frame : rex) {
                    hci_.send_l2cap(normal_remote_cid_, frame);
                    cleanse(frame);
                }
            }
        }

        for (auto& frame : ordinary_transport_->pump_pending(now)) {
            hci_.send_l2cap(normal_remote_cid_, frame);
            cleanse(frame);
        }

        if (!retransmitted) {
            if (auto poll = ordinary_transport_->poll_if_stalled()) {
                hci_.send_l2cap(normal_remote_cid_, *poll);
                cleanse(*poll);
            }
        }
    }

    bool establish_class_d(SetupCursor& cursor,
                           const std::function<void()>& control_pump) {
        sa_d_.class_c = false;
        sa_d_.role = RelayRole::initiator;
        sa_d_.x448 = generate_x448_keypair();
        fill_random_bytes(sa_d_.spi_i);
        fill_random_bytes(sa_d_.nonce_i);
        sa_d_.child_spi_i = random_nonzero_spi();
        sa_d_.sa_init_i_packet = encode_ordinary_sa_init_request(sa_d_.spi_i, sa_d_.nonce_i, sa_d_.x448.pub);
        ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, sa_d_.sa_init_i_packet));

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        while (std::chrono::steady_clock::now() < deadline && !sa_d_.established && !hci_.peer_disconnected()) {
            control_pump();
            pump_ordinary();
            auto pkt = hci_.receive_slice(std::chrono::milliseconds(200));
            if (!pkt) {
                continue;
            }
            const auto accepted = hci_.link().accept(*pkt);
            if (accepted.event) {
                hci_.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            const auto& l2 = *accepted.pdu;
            if (l2.cid == 0x0004) {
                hci_.send_att_reply(l2.payload);
            } else if (l2.cid == kCompanionLinkSignalingCid) {
                try {
                    hci_.handle_normal_signaling(peer_bt_cl_version_,
                                                 decode_companionlink_pdu(peer_bt_cl_version_, l2.payload));
                } catch (const std::exception& e) {
                    std::cerr << "WARN: BT_CL signaling ignored: " << e.what() << "\n";
                }
            } else if (l2.cid == kCompanionLinkTerminusLinkCid) {
                accept_ordinary_ertm(l2.payload,
                                     [this](std::span<const std::uint8_t> ike) {
                                         try {
                                             handle_class_d_handshake_ike(ike);
                                         } catch (const std::exception& e) {
                                             std::cerr << "WARN: Class-D handshake IKE ignored: "
                                                       << e.what() << "\n";
                                         }
                                     },
                                     {});
            } else {
                log_unhandled_cid(l2.cid, l2.payload);
            }
        }
        if (!sa_d_.established) {
            std::cerr << "FAIL: Class-D ordinary IKEv2 did not establish.\n";
            return false;
        }
        std::cout << "LINUX_RECORD_STATE_V1:CLASS_D_ESTABLISHED\n";
        cursor = establish_class_d_cursor(cursor);
        sa_d_.child_keys = derive_ordinary_child_keys(
            sa_d_.keys->sk_d(), sa_d_.nonce_i, sa_d_.nonce_r, sa_d_.child_spi_i, sa_d_.child_spi_r);
        relay_decoder_ = std::make_unique<NetworkRelayDecoder>(quartet_.resp_d, quartet_.init_d);
        return true;
    }

    template <typename StageLoopFn>
    bool bootstrap_post_connect_and_link_director(SetupCursor& cursor, StageLoopFn&& await_stage) {
        const OrdinaryResponderProfile profile = make_profile();
        auto meta_pt = encode_ordinary_metadata_plaintext(profile);
        send_informational(sa_d_, 3, false, meta_pt);
        cleanse(meta_pt);
        await_stage(std::chrono::seconds(15), [this]() { return meta_acked_; });

        auto unlock_pt = encode_class_c_unlock_plaintext(true);
        send_informational(sa_d_, 4, false, unlock_pt);
        cleanse(unlock_pt);

        // Wait up to 12 s for Watch-initiated Class-C (or remote unlock); then initiate if needed.
        await_stage(std::chrono::seconds(12), [this]() { return sa_c_.established || class_c_started_; });
        if (!sa_c_.established && !class_c_started_ && !hci_.peer_disconnected()) {
            // Wait briefly for remote_class_c_unlocked if not yet signaled.
            if (!remote_class_c_unlocked_) {
                await_stage(std::chrono::seconds(5),
                            [this]() { return remote_class_c_unlocked_ || class_c_started_; });
            }
            if (!class_c_started_ && remote_class_c_unlocked_) {
                start_class_c_initiator();
            }
        }
        if (class_c_started_ && !sa_c_.established) {
            await_stage(std::chrono::seconds(45), [this]() { return sa_c_.established; });
        }
        if (sa_c_.established && spi_nonzero(sa_c_.child_spi_i) && spi_nonzero(sa_c_.child_spi_r)) {
            sa_c_.child_keys = derive_ordinary_child_keys(
                sa_c_.keys->sk_d(), sa_c_.nonce_i, sa_c_.nonce_r, sa_c_.child_spi_i, sa_c_.child_spi_r);
            std::cout << "LINUX_RECORD_STATE_V1:CLASS_C_ESTABLISHED\n";
            cursor = advance_setup(cursor, SetupState::class_c_established);
        } else {
            std::cerr << "FAIL: Class-C ordinary IKEv2 did not establish.\n";
            return false;
        }

        director_identifier_ = link_director_sequence_seed();
        auto hello_pt = encode_link_director_plaintext(director_identifier_, kLinkDirectorHello);
        send_informational(sa_d_, 5, false, hello_pt);
        await_stage(std::chrono::seconds(60), [this]() { return ld_hello_acked_; });
        if (ld_hello_acked_ && !hci_.peer_disconnected()) {
            const std::array<std::uint8_t, 1> scalable{kLinkDirectorBluetoothScalable};
            auto state_pt = encode_link_director_plaintext_with_value(
                director_identifier_, kLinkDirectorDeviceLinkState, scalable);
            send_informational(sa_d_, 6, false, state_pt);
            await_stage(std::chrono::seconds(60), [this]() { return ld_state_acked_; });
        }

        await_stage(std::chrono::milliseconds(2000), []() { return false; });
        link_ready_ = true;
        g_control_link.emit("ev=link_ready pass=" + std::to_string(g_current_pass));
        return !hci_.peer_disconnected();
    }

    void accept_ordinary_ertm(
        std::span<const std::uint8_t> payload,
        const std::function<void(std::span<const std::uint8_t>)>& on_ike,
        const std::function<void(std::span<const std::uint8_t>, bool)>& on_clear_ip) {
        last_ordinary_inbound_ms_ = now_ms();
        ErtmInboundResult res;
        try {
            res = ordinary_transport_->accept(payload);
        } catch (const std::exception& e) {
            std::cerr << "WARN: ordinary ERTM accept ignored: " << e.what() << "\n";
            return;
        }
        if (res.supervision) {
            if (res.supervision_function == 0) {
                if (!has_logged_rr_ || res.supervision_sequence != last_logged_rr_seq_) {
                    has_logged_rr_ = true;
                    last_logged_rr_seq_ = res.supervision_sequence;
                    std::cout << "ERTM SUP RX: RR reqSeq=" << static_cast<unsigned>(res.supervision_sequence)
                              << " outstanding=" << ordinary_transport_->outstanding_count() << "\n";
                }
            } else {
                const char* fn_name = res.supervision_function == 1 ? "REJ"
                                    : res.supervision_function == 2 ? "RNR"
                                    : res.supervision_function == 3 ? "SREJ"
                                                                    : "SUP";
                std::cout << "ERTM SUP RX: " << fn_name
                          << " reqSeq=" << static_cast<unsigned>(res.supervision_sequence)
                          << " P=" << (res.supervision_poll ? 1 : 0)
                          << " F=" << (res.supervision_final ? 1 : 0) << "\n";
            }
        }
        for (auto& out : res.outbound_frames) {
            hci_.send_l2cap(normal_remote_cid_, out);
            cleanse(out);
        }
        const std::uint8_t tx_before = ordinary_transport_->next_tx_sequence();
        for (auto& sdu : res.delivered_sdu) {
            decode_relay_sdu(sdu, on_ike, on_clear_ip);
            cleanse(sdu);
        }
        pump_ordinary();
        if (res.acknowledgement_recommended && ordinary_transport_->next_tx_sequence() == tx_before) {
            hci_.send_l2cap(normal_remote_cid_, ordinary_transport_->build_receiver_ready());
        }
    }

    void route_ike_packet(std::span<const std::uint8_t> ike_pkt) {
        try {
            const auto hdr = decode_ike_header(ike_pkt);
            if (hdr.initiator_spi.size() == 8 && hdr.responder_spi.size() == 8 &&
                std::equal(hdr.initiator_spi.begin(), hdr.initiator_spi.end(), sa_d_.spi_i.begin())) {
                handle_post_connect_ike(sa_d_, hdr, ike_pkt);
                return;
            }
            if (hdr.exchange_type == kIkeExchangeSaInit && hdr.responder_spi.size() == 8 &&
                std::all_of(hdr.responder_spi.begin(), hdr.responder_spi.end(),
                            [](std::uint8_t b) { return b == 0; }) &&
                hdr.initiator_spi.size() == 8 &&
                !std::equal(hdr.initiator_spi.begin(), hdr.initiator_spi.end(), sa_d_.spi_i.begin())) {
                if (class_c_started_ || sa_c_.established) {
                    return;
                }
                begin_class_c_responder(ike_pkt);
                return;
            }
            if (class_c_started_ && hdr.initiator_spi.size() == 8 &&
                std::equal(hdr.initiator_spi.begin(), hdr.initiator_spi.end(), sa_c_.spi_i.begin())) {
                if (hdr.exchange_type == kIkeExchangeSaInit && sa_c_.sa_init_done) {
                    return;
                }
                if (!sa_c_.established) {
                    handle_class_c_handshake_ike(hdr, ike_pkt);
                } else {
                    handle_post_connect_ike(sa_c_, hdr, ike_pkt);
                }
            }
        } catch (const std::exception& e) {
            std::cerr << "WARN: IKE packet ignored: " << e.what() << "\n";
        }
    }

    void handle_relay_ip(std::span<const std::uint8_t> ip_pkt,
                         const std::function<void(std::span<const std::uint8_t>, bool)>& on_clear_ip) {
        if (ip_pkt.size() < 40 || (ip_pkt[0] >> 4U) != 6) {
            return;
        }
        const std::uint8_t next_hdr = ip_pkt[6];
        if (next_hdr != 50) {
            if (on_clear_ip) {
                on_clear_ip(ip_pkt, false);
            }
            return;
        }
        const auto esp = ip_pkt.subspan(40);
        if (esp.size() < 8) {
            return;
        }
        std::array<std::uint8_t, 4> spi{};
        std::copy_n(esp.begin(), 4, spi.begin());

        OrdinarySaState* match_sa = nullptr;
        bool is_class_c = false;
        const std::array<std::uint8_t, 36>* key_ptr = nullptr;

        if (sa_d_.child_keys && std::equal(spi.begin(), spi.end(), sa_d_.child_spi_i.begin())) {
            match_sa = &sa_d_;
            is_class_c = false;
            key_ptr = &sa_d_.child_keys->responder;
        } else if (sa_c_.child_keys) {
            const auto& recv_spi =
                (sa_c_.role == RelayRole::initiator) ? sa_c_.child_spi_i : sa_c_.child_spi_r;
            if (std::equal(spi.begin(), spi.end(), recv_spi.begin())) {
                match_sa = &sa_c_;
                is_class_c = true;
                key_ptr = (sa_c_.role == RelayRole::initiator) ? &sa_c_.child_keys->responder
                                                               : &sa_c_.child_keys->initiator;
            }
        }
        if (match_sa == nullptr || key_ptr == nullptr) {
            return;
        }
        try {
            const auto plain = decrypt_ordinary_esp(spi, *key_ptr, esp);
            if (!on_clear_ip || plain.payload.size() > 0xffffU) {
                return;
            }
            std::vector<std::uint8_t> reconstructed(40 + plain.payload.size());
            std::copy_n(ip_pkt.begin(), 40, reconstructed.begin());
            const std::uint16_t plen = static_cast<std::uint16_t>(plain.payload.size());
            reconstructed[4] = static_cast<std::uint8_t>((plen >> 8U) & 0xffU);
            reconstructed[5] = static_cast<std::uint8_t>(plen & 0xffU);
            reconstructed[6] = plain.next_header;
            std::copy(plain.payload.begin(), plain.payload.end(), reconstructed.begin() + 40);
            on_clear_ip(reconstructed, is_class_c);
        } catch (const std::exception& e) {
            std::cerr << "WARN: ESP decrypt ignored: " << e.what() << "\n";
        }
    }

    void send_esp_ipv6(std::span<const std::uint8_t> inner_ipv6, bool class_c) {
        if (inner_ipv6.size() < 40 || !ordinary_transport_ || hci_.peer_disconnected()) {
            return;
        }
        OrdinarySaState& sa = class_c ? sa_c_ : sa_d_;
        if (!sa.child_keys) {
            return;
        }
        const std::uint8_t tc = static_cast<std::uint8_t>(((inner_ipv6[0] & 0x0fU) << 4U) | (inner_ipv6[1] >> 4U));
        const std::uint8_t dscp = static_cast<std::uint8_t>(tc >> 2U);
        const std::size_t cls = static_cast<std::size_t>(ordinary_traffic_class(dscp)) & 3U;
        const std::uint32_t seq = ++sa.esp_seq[cls];

        const auto& send_spi = (sa.role == RelayRole::initiator) ? sa.child_spi_r : sa.child_spi_i;
        const auto& send_key = (sa.role == RelayRole::initiator) ? sa.child_keys->initiator : sa.child_keys->responder;
        auto esp = encrypt_ordinary_esp(send_spi, send_key, seq, inner_ipv6.subspan(40), inner_ipv6[6]);
        if (esp.size() > 0xffffU) {
            return;
        }

        std::vector<std::uint8_t> outer(40 + esp.size());
        std::copy_n(inner_ipv6.begin(), 40, outer.begin());
        const std::uint16_t esp_len = static_cast<std::uint16_t>(esp.size());
        outer[4] = static_cast<std::uint8_t>((esp_len >> 8U) & 0xffU);
        outer[5] = static_cast<std::uint8_t>(esp_len & 0xffU);
        outer[6] = 50;
        std::copy(esp.begin(), esp.end(), outer.begin() + 40);

        auto encoded = encode_best_ipv6(outer, quartet_.init_d, quartet_.resp_d);
        ordinary_send(encoded);
    }

    std::uint16_t send_custom_link_director(int ld_type, std::span<const std::uint8_t> value) {
        const std::uint16_t id = next_ld_cmd_id_++;
        if (next_ld_cmd_id_ > 31) {
            next_ld_cmd_id_ = 16;
        }
        auto pt = encode_link_director_plaintext_with_value(director_identifier_, ld_type, value);
        send_informational(sa_d_, id, false, pt);
        return id;
    }

    [[nodiscard]] ErtmSession* ordinary_transport() noexcept { return ordinary_transport_.get(); }
    [[nodiscard]] const Ipv6Quartet& quartet() const noexcept { return quartet_; }
    [[nodiscard]] bool link_ready() const noexcept { return link_ready_; }
    [[nodiscard]] bool peer_class_c_unlocked() const noexcept { return remote_class_c_unlocked_; }
    [[nodiscard]] std::uint64_t last_ordinary_inbound_ms() const noexcept { return last_ordinary_inbound_ms_; }

private:
    static SetupCursor establish_class_d_cursor(SetupCursor cursor) {
        return ::aw::establish_class_d(cursor, true);
    }

    [[nodiscard]] OrdinaryResponderProfile make_profile() {
        ids_device_id_cache_ = bundle_.local_material->ids_device_id_data();
        OrdinaryResponderProfile profile;
        device_name_cache_ = bundle_.local_material->device_name_data();
        build_version_cache_ = bundle_.local_material->build_version_data();
        profile.device_name = device_name_cache_;
        profile.build_version = build_version_cache_;
        profile.local_prelude = std::string_view(
            reinterpret_cast<const char*>(ordinary_local_prelude_.data()), ordinary_local_prelude_.size());
        profile.ids_device_id = as_bytes(ids_device_id_cache_);
        profile.device_type = bundle_.local_material->device_type();
        profile.keys_after_first_unlock = true;
        profile.always_on_wifi = bundle_.local_material->always_on_wifi();
        profile.initiator_class_d = quartet_.init_d;
        profile.responder_class_d = quartet_.resp_d;
        profile.initiator_class_c = quartet_.init_c;
        profile.responder_class_c = quartet_.resp_c;
        return profile;
    }

    void send_informational(OrdinarySaState& sa, std::uint32_t msg_id, bool is_response,
                            std::span<const std::uint8_t> plaintext) {
        if (!sa.channel) {
            return;
        }
        std::uint8_t flags = 0;
        if (sa.role == RelayRole::initiator) {
            flags = is_response ? static_cast<std::uint8_t>(kIkeFlagResponse | kIkeFlagInitiator)
                                : kIkeFlagInitiator;
        } else {
            flags = is_response ? kIkeFlagResponse : 0;
        }
        const std::uint8_t first_payload = plaintext.empty() ? 0 : kIkePayloadNotify;
        auto packets = sa.channel->seal(kIkeExchangeInformational, msg_id, flags, first_payload, plaintext);
        for (auto& p : packets) {
            ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, p));
            cleanse(p);
        }
    }

    void decode_relay_sdu(std::span<const std::uint8_t> sdu,
                          const std::function<void(std::span<const std::uint8_t>)>& on_ike,
                          const std::function<void(std::span<const std::uint8_t>, bool)>& on_clear_ip) {
        try {
            auto frames = relay_decoder_->push(sdu);
            for (const auto& f : frames) {
                if (f.type == kNetworkRelayIkev2PointToPoint) {
                    if (on_ike) {
                        on_ike(f.payload);
                    }
                } else if (!f.ip_packet.empty()) {
                    handle_relay_ip(f.ip_packet, on_clear_ip);
                }
            }
        } catch (const std::exception&) {
            if (sa_d_.established) {
                relay_decoder_ = std::make_unique<NetworkRelayDecoder>(quartet_.resp_d, quartet_.init_d);
            } else {
                relay_decoder_ = std::make_unique<NetworkRelayDecoder>();
            }
            if (looks_like_raw_ike(sdu) && on_ike) {
                on_ike(sdu);
            }
        }
    }

    void handle_class_d_handshake_ike(std::span<const std::uint8_t> ike_pkt) {
        handle_initiator_handshake_ike(sa_d_, ike_pkt, false);
    }

    void handle_initiator_handshake_ike(OrdinarySaState& sa, std::span<const std::uint8_t> ike_pkt, bool class_c) {
        if (!sa.sa_init_done) {
            const auto resp = parse_ordinary_sa_init_response(ike_pkt, sa.spi_i);
            sa.spi_r = resp.responder_spi;
            sa.nonce_r = resp.nonce;
            sa.sa_init_r_packet.assign(ike_pkt.begin(), ike_pkt.end());
            sa.keys = IkeSaKeys::from_x448(
                sa.x448.priv, resp.public_key, sa.spi_i, sa.spi_r, sa.nonce_i, sa.nonce_r);
            sa.sk_pi_init = sa.keys->sk_pi();
            sa.sk_pr_init = sa.keys->sk_pr();
            auto kem_opt = mlkem768::PrivateKey::generate();
            if (!kem_opt) {
                throw std::runtime_error("ML-KEM-768 keygen failed");
            }
            sa.kem = std::move(*kem_opt);
            sa.channel = IkeProtectedChannel::create(sa.spi_i, sa.spi_r, sa.keys->sk_ei(), sa.keys->sk_er());
            const auto ke_payload = encode_ordinary_mlkem768_ke(sa.kem.public_key());
            sa.int_auth_i = ike_intermediate_auth(
                sa.spi_i, sa.spi_r, sa.sk_pi_init, false, kIkePayloadKe, ke_payload);
            auto pkts = sa.channel->seal(kIkeExchangeIntermediate, 1, kIkeFlagInitiator, kIkePayloadKe, ke_payload);
            for (auto& p : pkts) {
                ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, p));
            }
            sa.sa_init_done = true;
            return;
        }

        if (!sa.intermediate_done) {
            auto reassembled = sa.channel->receive(ike_pkt, kIkeExchangeIntermediate, 1, kIkeFlagResponse);
            if (!reassembled) {
                return;
            }
            sa.int_auth_r = ike_intermediate_auth(
                sa.spi_i, sa.spi_r, sa.sk_pr_init, true, reassembled->first_payload, reassembled->plaintext);
            const auto ct_vec = parse_ordinary_mlkem768_ke(reassembled->plaintext, mlkem768::kCiphertextLength);
            std::array<std::uint8_t, mlkem768::kCiphertextLength> ct{};
            std::copy_n(ct_vec.begin(), ct.size(), ct.begin());
            auto ss = sa.kem.decapsulate(ct);
            if (!ss) {
                throw std::runtime_error("ML-KEM-768 decapsulation failed");
            }
            sa.keys = sa.keys->after_additional_exchange(*ss);
            cleanse(*ss);
            sa.channel = IkeProtectedChannel::create(sa.spi_i, sa.spi_r, sa.keys->sk_ei(), sa.keys->sk_er());

            if (bundle_.peer_identity.size() < 48) {
                throw std::runtime_error("Invalid peer_identity size");
            }
            std::array<std::uint8_t, 16> peer_uuid{};
            std::copy_n(bundle_.peer_identity.begin(), 16, peer_uuid.begin());
            std::array<std::uint8_t, 32> peer_id_x{};
            std::copy_n(bundle_.peer_identity.begin() + 16, 32, peer_id_x.begin());
            std::array<std::uint8_t, 79> pad{};
            fill_random_bytes(pad);
            const auto eph = generate_x25519_keypair();
            const auto pt = encrypted_key_id_plaintext(peer_uuid, pad);
            const auto sealed = seal_encrypted_key_id(
                peer_id_x, class_c ? kClassCServiceId : kClassDServiceId,
                sa.nonce_i, sa.nonce_r, sa.spi_i, sa.spi_r, pt, eph.priv);
            const auto idi_arr = encrypted_key_id_body(sealed);
            const std::span<const std::uint8_t> idi_body(idi_arr);

            const auto signed_octets = ordinary_ike_signed_octets(
                sa.sa_init_i_packet, sa.nonce_r, sa.keys->sk_pi(), idi_body,
                sa.int_auth_i, sa.int_auth_r, 2);
            const auto ed_priv = class_c ? bundle_.local_material->class_c_ed25519_private()
                                         : bundle_.local_material->class_d_ed25519_private();
            const auto sig = sign_ordinary_ed25519(ed_priv, signed_octets);
            const auto auth_body = encode_ordinary_ed25519_auth_body(sig);
            auto auth_pt = encode_ordinary_ike_auth_request(idi_body, auth_body, sa.child_spi_i, class_c);
            auto pkts = sa.channel->seal(kIkeExchangeAuth, 2, kIkeFlagInitiator, kIkePayloadIdi, auth_pt);
            cleanse(auth_pt);
            for (auto& p : pkts) {
                ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, p));
                cleanse(p);
            }
            sa.intermediate_done = true;
            return;
        }

        if (!sa.established) {
            auto reassembled = sa.channel->receive(ike_pkt, kIkeExchangeAuth, 2, kIkeFlagResponse);
            if (!reassembled) {
                return;
            }
            parse_initiator_auth_response(sa, reassembled->first_payload, reassembled->plaintext, class_c);
            cleanse(reassembled->plaintext);
            sa.established = true;
        }
    }

    void parse_initiator_auth_response(OrdinarySaState& sa, std::uint8_t first_payload,
                                       std::span<const std::uint8_t> plaintext, bool class_c) {
        const auto payloads = parse_ike_payload_chain(first_payload, plaintext);

        std::optional<std::span<const std::uint8_t>> idr_body;
        std::optional<std::span<const std::uint8_t>> auth_body;
        std::optional<std::span<const std::uint8_t>> cp_body;
        std::optional<std::span<const std::uint8_t>> sa_body;
        bool saw_version_24 = false;
        bool has_init_d = false;
        bool has_resp_d = false;
        bool has_init_c = false;
        bool has_resp_c = false;
        std::string diag_types;

        for (const auto& p : payloads) {
            if (!diag_types.empty()) diag_types += ',';
            diag_types += std::to_string(static_cast<unsigned>(p.payload_type));
            if (p.payload_type == kIkePayloadIdr && !idr_body) {
                idr_body = p.body;
            } else if (p.payload_type == kIkePayloadAuth && !auth_body) {
                auth_body = p.body;
            } else if (p.payload_type == kIkePayloadCp && !cp_body) {
                cp_body = p.body;
            } else if (p.payload_type == kIkePayloadSa && !sa_body) {
                sa_body = p.body;
            } else if (p.payload_type == kIkePayloadNotify) {
                const auto n = parse_ike_notify_body(p.body);
                if (!n) {
                    continue;
                }
                diag_types += "(N:" + std::to_string(static_cast<unsigned>(n->type)) + ")";
                if (n->type == kNotifyTerminusVersion) {
                    if ((n->data.size() == 2 && read_u16_be(n->data) == kTerminusProtocolVersion) ||
                        (n->data.size() == 4 && read_u32_be(n->data) == kTerminusProtocolVersion)) {
                        saw_version_24 = true;
                    }
                } else if (n->type == kNotifyInitiatorClassD && n->data.size() == 16) {
                    std::copy_n(n->data.begin(), 16, quartet_.init_d.begin());
                    has_init_d = true;
                } else if (n->type == kNotifyResponderClassD && n->data.size() == 16) {
                    std::copy_n(n->data.begin(), 16, quartet_.resp_d.begin());
                    has_resp_d = true;
                } else if (n->type == kNotifyInitiatorClassC && n->data.size() == 16) {
                    std::copy_n(n->data.begin(), 16, quartet_.init_c.begin());
                    has_init_c = true;
                } else if (n->type == kNotifyResponderClassC && n->data.size() == 16) {
                    std::copy_n(n->data.begin(), 16, quartet_.resp_c.begin());
                    has_resp_c = true;
                } else if (n->type == kNotifyLocalPrelude) {
                    watch_prelude_.assign(n->data.begin(), n->data.end());
                } else if (n->type == kNotifyIdsDeviceId) {
                    watch_ids_device_id_.assign(n->data.begin(), n->data.end());
                } else if (n->type == kNotifyKeysAfterFirstUnlock && !n->data.empty()) {
                    if ((n->data[0] & 0x80U) != 0) {
                        remote_class_c_unlocked_ = true;
                    }
                }
            }
        }

        if (!idr_body || !auth_body || !sa_body) {
            throw std::runtime_error("Missing IDr/AUTH/SA in IKE_AUTH response (payloads=" + diag_types + ")");
        }
        if (idr_body->size() == kEncryptedKeyIdBodyLength &&
            (*idr_body)[0] == 0x0b && (*idr_body)[1] == 0x00 && (*idr_body)[2] == 0x00 && (*idr_body)[3] == 0x00) {
            std::array<std::uint8_t, kEncryptedKeyIdLength> sealed_in{};
            std::copy_n(idr_body->begin() + 4, kEncryptedKeyIdLength, sealed_in.begin());
            (void)open_encrypted_key_id(
                bundle_.local_material->identity_x25519_private(),
                class_c ? kClassCServiceId : kClassDServiceId,
                sa.nonce_i, sa.nonce_r, sa.spi_i, sa.spi_r, sealed_in,
                bundle_.local_material->identity_uuid());
        } else {
            const auto expected_idr = ordinary_service_identifier(class_c);
            if (idr_body->size() != expected_idr.size() ||
                !std::equal(expected_idr.begin(), expected_idr.end(), idr_body->begin())) {
                throw std::runtime_error("IDr mismatch in IKE_AUTH response (len=" +
                                         std::to_string(idr_body->size()) + ")");
            }
        }

        const auto peer_ed = extract_ed25519_pub_from_keys(
            class_c ? bundle_.peer_class_c_keys : bundle_.peer_class_d_keys);
        const auto signed_octets = ordinary_ike_signed_octets(
            sa.sa_init_r_packet, sa.nonce_i, sa.keys->sk_pr(), *idr_body,
            sa.int_auth_i, sa.int_auth_r, 2);
        if (!verify_ed25519_auth_payload(*auth_body, peer_ed, signed_octets)) {
            throw std::runtime_error("Responder AUTH Ed25519 verification failed");
        }

        if (sa_body->size() < 12) {
            throw std::runtime_error("Responder SA payload too short");
        }
        std::copy_n(sa_body->begin() + 8, 4, sa.child_spi_r.begin());
        if (!spi_nonzero(sa.child_spi_r)) {
            throw std::runtime_error("Responder child SPI is zero");
        }

        if (!class_c) {
            if (!saw_version_24 || !has_init_d || !has_resp_d || !has_init_c || !has_resp_c) {
                throw std::runtime_error("Missing required Class-D private notifies");
            }
            const std::array<std::array<std::uint8_t, 16>, 4> addrs{
                quartet_.init_d, quartet_.resp_d, quartet_.init_c, quartet_.resp_c};
            for (std::size_t i = 0; i < 4; ++i) {
                for (std::size_t j = i + 1; j < 4; ++j) {
                    if (addrs[i] == addrs[j]) {
                        throw std::runtime_error("IPv6 quartet addresses are not distinct");
                    }
                }
            }
        }

        if (!class_c && !cp_body) {
            throw std::runtime_error("Missing CP payload in IKE_AUTH response");
        }
        if (cp_body) {
            const auto& exp_init = class_c ? quartet_.init_c : quartet_.init_d;
            const auto& exp_resp = class_c ? quartet_.resp_c : quartet_.resp_d;
            if (cp_body->size() != 44 || (*cp_body)[0] != 0x02 || (*cp_body)[1] != 0 ||
                (*cp_body)[2] != 0 || (*cp_body)[3] != 0 ||
                read_u16_be(cp_body->subspan(4, 2)) != 0x6566 ||
                read_u16_be(cp_body->subspan(6, 2)) != 16 ||
                !std::equal(exp_init.begin(), exp_init.end(), cp_body->begin() + 8) ||
                read_u16_be(cp_body->subspan(24, 2)) != 0x6567 ||
                read_u16_be(cp_body->subspan(26, 2)) != 16 ||
                !std::equal(exp_resp.begin(), exp_resp.end(), cp_body->begin() + 28)) {
                throw std::runtime_error("CP attribute validation failed in IKE_AUTH response");
            }
        }
    }

    void start_class_c_initiator() {
        class_c_started_ = true;
        sa_c_ = OrdinarySaState{};
        sa_c_.class_c = true;
        sa_c_.role = RelayRole::initiator;
        sa_c_.x448 = generate_x448_keypair();
        fill_random_bytes(sa_c_.spi_i);
        fill_random_bytes(sa_c_.nonce_i);
        sa_c_.child_spi_i = random_nonzero_spi();
        sa_c_.sa_init_i_packet = encode_ordinary_sa_init_request(sa_c_.spi_i, sa_c_.nonce_i, sa_c_.x448.pub);
        ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, sa_c_.sa_init_i_packet));
    }

    void begin_class_c_responder(std::span<const std::uint8_t> ike_pkt) {
        const auto req = parse_ordinary_sa_init_request(ike_pkt);
        class_c_started_ = true;
        sa_c_ = OrdinarySaState{};
        sa_c_.class_c = true;
        sa_c_.role = RelayRole::responder;
        sa_c_.spi_i = req.initiator_spi;
        sa_c_.nonce_i = req.nonce;
        sa_c_.sa_init_i_packet.assign(ike_pkt.begin(), ike_pkt.end());
        sa_c_.x448 = generate_x448_keypair();
        fill_random_bytes(sa_c_.spi_r);
        fill_random_bytes(sa_c_.nonce_r);
        sa_c_.child_spi_r = random_nonzero_spi();

        sa_c_.sa_init_r_packet = encode_ordinary_sa_init_response(
            sa_c_.spi_i, sa_c_.spi_r, sa_c_.nonce_r, sa_c_.x448.pub);
        ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, sa_c_.sa_init_r_packet));

        sa_c_.keys = IkeSaKeys::from_x448(
            sa_c_.x448.priv, req.public_key, sa_c_.spi_i, sa_c_.spi_r, sa_c_.nonce_i, sa_c_.nonce_r);
        sa_c_.sk_pi_init = sa_c_.keys->sk_pi();
        sa_c_.sk_pr_init = sa_c_.keys->sk_pr();
        sa_c_.channel = IkeProtectedChannel::create(
            sa_c_.spi_i, sa_c_.spi_r, sa_c_.keys->sk_er(), sa_c_.keys->sk_ei());
        sa_c_.sa_init_done = true;
    }

    void handle_class_c_handshake_ike(const IkeHeader& hdr, std::span<const std::uint8_t> ike_pkt) {
        if (sa_c_.role == RelayRole::initiator) {
            handle_initiator_handshake_ike(sa_c_, ike_pkt, true);
            return;
        }
        if (!sa_c_.intermediate_done) {
            auto reassembled = sa_c_.channel->receive(ike_pkt, kIkeExchangeIntermediate, 1, kIkeFlagInitiator);
            if (!reassembled) {
                return;
            }
            sa_c_.int_auth_i = ike_intermediate_auth(
                sa_c_.spi_i, sa_c_.spi_r, sa_c_.sk_pi_init, false,
                reassembled->first_payload, reassembled->plaintext);
            const auto pk_vec = parse_ordinary_mlkem768_ke(reassembled->plaintext, mlkem768::kPublicKeyLength);
            std::array<std::uint8_t, mlkem768::kPublicKeyLength> pk{};
            std::copy_n(pk_vec.begin(), pk.size(), pk.begin());
            auto encap = mlkem768::encapsulate_to_public_key(pk);
            if (!encap) {
                throw std::runtime_error("ML-KEM-768 encapsulation failed");
            }
            const auto ke_resp = encode_ordinary_mlkem768_ke(encap->ciphertext);
            sa_c_.int_auth_r = ike_intermediate_auth(
                sa_c_.spi_i, sa_c_.spi_r, sa_c_.sk_pr_init, true, kIkePayloadKe, ke_resp);
            auto pkts = sa_c_.channel->seal(kIkeExchangeIntermediate, 1, kIkeFlagResponse, kIkePayloadKe, ke_resp);
            for (auto& p : pkts) {
                ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, p));
            }
            sa_c_.keys = sa_c_.keys->after_additional_exchange(encap->shared_secret);
            cleanse(encap->shared_secret);
            sa_c_.channel = IkeProtectedChannel::create(
                sa_c_.spi_i, sa_c_.spi_r, sa_c_.keys->sk_er(), sa_c_.keys->sk_ei());
            sa_c_.intermediate_done = true;
            return;
        }
        if (!sa_c_.established) {
            (void)hdr;
            auto reassembled = sa_c_.channel->receive(ike_pkt, kIkeExchangeAuth, 2, kIkeFlagInitiator);
            if (!reassembled) {
                return;
            }
            const auto payloads = parse_ike_payload_chain(reassembled->first_payload, reassembled->plaintext);
            std::optional<std::span<const std::uint8_t>> idi_body;
            std::optional<std::span<const std::uint8_t>> auth_body;
            std::optional<std::span<const std::uint8_t>> sa_body;
            for (const auto& p : payloads) {
                if (p.payload_type == kIkePayloadIdi && !idi_body) idi_body = p.body;
                else if (p.payload_type == kIkePayloadAuth && !auth_body) auth_body = p.body;
                else if (p.payload_type == kIkePayloadSa && !sa_body) sa_body = p.body;
            }
            if (!idi_body || !auth_body || !sa_body ||
                idi_body->size() != kEncryptedKeyIdBodyLength || sa_body->size() < 12) {
                throw std::runtime_error("Malformed Class-C responder IKE_AUTH request");
            }
            std::array<std::uint8_t, kEncryptedKeyIdLength> sealed_in{};
            std::copy_n(idi_body->begin() + 4, kEncryptedKeyIdLength, sealed_in.begin());
            (void)open_encrypted_key_id(
                bundle_.local_material->identity_x25519_private(), kClassCServiceId,
                sa_c_.nonce_i, sa_c_.nonce_r, sa_c_.spi_i, sa_c_.spi_r, sealed_in,
                bundle_.local_material->identity_uuid());

            const auto peer_ed = extract_ed25519_pub_from_keys(bundle_.peer_class_c_keys);
            const auto signed_i = ordinary_ike_signed_octets(
                sa_c_.sa_init_i_packet, sa_c_.nonce_r, sa_c_.keys->sk_pi(), *idi_body,
                sa_c_.int_auth_i, sa_c_.int_auth_r, 2);
            if (!verify_ed25519_auth_payload(*auth_body, peer_ed, signed_i)) {
                throw std::runtime_error("Class-C initiator AUTH verification failed");
            }
            std::copy_n(sa_body->begin() + 8, 4, sa_c_.child_spi_i.begin());
            if (!spi_nonzero(sa_c_.child_spi_i)) {
                throw std::runtime_error("Class-C initiator child SPI is zero");
            }

            const auto idr_vec = ordinary_service_identifier(true);
            const std::span<const std::uint8_t> idr_body(idr_vec);
            const auto signed_r = ordinary_ike_signed_octets(
                sa_c_.sa_init_r_packet, sa_c_.nonce_i, sa_c_.keys->sk_pr(), idr_body,
                sa_c_.int_auth_i, sa_c_.int_auth_r, 2);
            const auto sig_r = sign_ordinary_ed25519(
                bundle_.local_material->class_c_ed25519_private(), signed_r);
            const auto auth_r = encode_ordinary_ed25519_auth_body(sig_r);
            const auto profile = make_profile();
            auto resp_pt = encode_ordinary_ike_auth_response(
                idr_body, auth_r, sa_c_.child_spi_r, profile, true);
            std::uint8_t first_p = kIkePayloadIdr;
            try {
                (void)parse_ike_payload_chain(kIkePayloadNotify, resp_pt);
                first_p = kIkePayloadNotify;
            } catch (const std::exception&) {
                first_p = kIkePayloadIdr;
            }
            auto pkts = sa_c_.channel->seal(kIkeExchangeAuth, 2, kIkeFlagResponse, first_p, resp_pt);
            cleanse(resp_pt);
            for (auto& p : pkts) {
                ordinary_send_control(encode_network_relay_frame(kNetworkRelayIkev2PointToPoint, p));
                cleanse(p);
            }
            sa_c_.established = true;
        }
    }

    void handle_post_connect_ike(OrdinarySaState& sa, const IkeHeader& hdr,
                                 std::span<const std::uint8_t> ike_pkt) {
        if (hdr.exchange_type != kIkeExchangeInformational || !sa.channel) {
            return;
        }
        std::optional<IkeReassembled> reassembled;
        try {
            reassembled = sa.channel->receive(ike_pkt, hdr.exchange_type, hdr.message_id, hdr.flags);
        } catch (const std::exception& e) {
            std::cerr << "WARN: IKE INFORMATIONAL decrypt failed: " << e.what() << "\n";
            return;
        }
        if (!reassembled) {
            return;
        }
        if ((hdr.flags & kIkeFlagResponse) != 0) {
            if (!sa.class_c) {
                if (hdr.message_id == 3) meta_acked_ = true;
                else if (hdr.message_id == 4) unlock_acked_ = true;
                else if (hdr.message_id == 5) ld_hello_acked_ = true;
                else if (hdr.message_id == 6) ld_state_acked_ = true;
            }
            cleanse(reassembled->plaintext);
            return;
        }

        if (reassembled->plaintext.empty()) {
            std::cout << "IKE PC RX: msgId=" << hdr.message_id << " empty DPD keepalive\n";
            send_informational(sa, hdr.message_id, true, {});
            return;
        }

        try {
            const auto obs = parse_ordinary_post_connect_plaintext(reassembled->plaintext);
            if (obs.has_unlock && obs.unlocked) {
                remote_class_c_unlocked_ = true;
            }
            const std::string flags_hex = (hdr.flags & kIkeFlagInitiator) != 0 ? "08" : "00";
            g_control_link.emit("ev=pc_rx flags=" + flags_hex + " hex=" + control_hex(reassembled->plaintext));
            std::cout << "IKE PC RX: msgId=" << hdr.message_id << " shape=" << obs.notify_shape;
            if (obs.has_link_director) {
                std::cout << " ld=" << obs.link_director;
            }
            if (obs.has_unlock) {
                std::cout << " unlocked=" << (obs.unlocked ? 1 : 0);
            }
            std::cout << "\n";
        } catch (const std::exception& e) {
            std::cerr << "WARN: post-connect INFORMATIONAL parse failed: " << e.what() << "\n";
        }
        cleanse(reassembled->plaintext);

        send_informational(sa, hdr.message_id, true, {});
    }

    HciLinkSession& hci_;
    std::uint8_t peer_bt_cl_version_ = 0;
    const PairedIdentityBundle& bundle_;
    bool resume_encrypted_ = false;
    std::uint16_t normal_remote_cid_ = 0;
    std::unique_ptr<ErtmSession> ordinary_transport_;
    std::vector<std::uint8_t> ordinary_local_prelude_;
    std::unique_ptr<NetworkRelayDecoder> relay_decoder_;

    OrdinarySaState sa_d_;
    OrdinarySaState sa_c_;
    Ipv6Quartet quartet_;
    std::vector<std::uint8_t> watch_prelude_;
    std::vector<std::uint8_t> watch_ids_device_id_;
    std::string device_name_cache_;
    std::string build_version_cache_;
    std::string ids_device_id_cache_;

    bool remote_class_c_unlocked_ = false;
    bool class_c_started_ = false;
    bool meta_acked_ = false;
    bool unlock_acked_ = false;
    bool ld_hello_acked_ = false;
    bool ld_state_acked_ = false;
    bool link_ready_ = false;
    std::uint64_t director_identifier_ = 0;
    std::uint16_t next_ld_cmd_id_ = 16;

    std::uint64_t last_ordinary_inbound_ms_ = 0;
    std::uint64_t last_silence_log_ms_ = 0;
    std::uint64_t last_ertm_retransmit_ms_ = 0;
    std::optional<std::uint8_t> last_oldest_seq_;
    bool has_logged_rr_ = false;
    std::uint8_t last_logged_rr_seq_ = 0;
};

// ---------------------------------------------------------------------------
// 6. IDS Transport Multiplexer (TCP, RFC 5961, NWSC, IDS Control, SocketPair)
// ---------------------------------------------------------------------------

struct IdsDataFlow {
    IdsDataFlow(std::uint64_t id, bool c, std::uint16_t lp, std::uint16_t rp, TcpStream s)
        : flow_id(id), class_c(c), local_port(lp), remote_port(rp), stream(std::move(s)) {}

    std::uint64_t flow_id = 0;
    bool class_c = false;
    std::uint16_t local_port = 0;
    std::uint16_t remote_port = 0;
    TcpStream stream;
    bool nwsc_accepted = false;
    bool is_probe = false;
    bool is_control = false;
    std::uint16_t probe_target_port = 0;
    std::string service_name;
    bool socket_pair_handshake_sent = false;
    bool socket_pair_handshake_received = false;
    bool lane_ready_emitted = false;
    NwscFrameSplitter nwsc_splitter;
    IdsSocketPairStreamDecoder socket_pair_decoder;
    IdsSocketPairFragmentReassembler fragment_reassembler;
};

class IdsTransportMux {
public:
    IdsTransportMux(OrdinaryLinkEngine& ordinary)
        : ordinary_(ordinary),
          stale_store_(env_or_default("AW_STALE_FLOWS_FILE", ".awactiwow-stale-flows")),
          nwsc_seq_path_(env_or_default("AW_NWSC_SEQ_FILE", ".awactiwow-nwsc-seq")),
          nwsc_seq_(init_nwsc_sequence(nwsc_seq_path_)),
          nwsc_d_(NwscHandshake::derive(as_bytes("IDS-CLASS-D"), ordinary_.quartet().init_d, nwsc_seq_)),
          nwsc_c_(NwscHandshake::derive(as_bytes("IDS-CLASS-C"), ordinary_.quartet().init_c, nwsc_seq_)) {
        stale_store_.load(seeded_stale_flows_, stale_flows_);
    }

    struct Callbacks {
        std::function<void(const std::string& lane_service, std::uint32_t seq)> on_ack;
        std::function<void(IdsDataFlow& flow, const IdsAppMessage& msg)> on_app_message;
        std::function<void()> on_appstore_fragment_progress;
    };

    void set_callbacks(Callbacks cb) { callbacks_ = std::move(cb); }
    void set_appstore_lane_port(std::optional<std::uint16_t> port) { appstore_lane_port_ = port; }

    void initialize_device_info() {
        if (!ids_device_info_) {
            const std::string path = env_or_default("AW_IDS_IDENTITY_FILE", ".awactiwow-ids-identity");
            ids_protection_identity_ = load_or_create_ids_protection_identity(path);
            ids_device_info_ = std::make_unique<IdsDeviceInfoExchange>(
                load_or_create_ids_device_uuid(), ids_protection_identity_);
        }
    }

    void send_device_info_request_if_needed() {
        initialize_device_info();
        if (device_info_req_sent_) {
            return;
        }
        auto* lane = find_nano_lane(false);
        if (lane == nullptr) {
            return;
        }
        const auto payload = ids_device_info_->begin();
        if (!payload.empty()) {
            send_data_on_flow(*lane, kIdsCredentialsTopic, payload, kIdsAppFlagWantsAppAck);
            device_info_req_sent_ = true;
        }
    }

    void tick_bootstrap(std::chrono::steady_clock::time_point phase_start) {
        fire_proactive_stale_resets(true, 8);
        const auto elapsed = std::chrono::steady_clock::now() - phase_start;
        if (!probes_launched_ && !ids_control_open_ && elapsed >= std::chrono::milliseconds(1500)) {
            probes_launched_ = true;
            launch_key_probe(false, kIdsDataPort);
            launch_key_probe(false, kIdsControlPort);
            launch_key_probe(true, kIdsDataPort);
            launch_key_probe(true, kIdsControlPort);
        }
        if (!control_open_started_ && !ids_control_open_ && elapsed >= std::chrono::milliseconds(3500)) {
            control_open_started_ = true;
            launch_ids_control_channel();
        }
    }

    void retransmit_tcp() {
        auto* ertm = ordinary_.ordinary_transport();
        if (ertm == nullptr || ertm->pending_count() != 0 || ertm->outstanding_count() != 0) {
            return;
        }
        const std::uint64_t now = now_ms();
        if (now - last_tcp_retransmit_ms_ < kTcpRetransmitIntervalMs) {
            return;
        }
        last_tcp_retransmit_ms_ = now;
        if (ids_control_stream_) {
            for (const auto& pkt : ids_control_stream_->stream.retransmit_outstanding()) {
                ordinary_.send_esp_ipv6(pkt, ids_control_stream_->class_c);
            }
        }
        if (data_flows_.empty()) {
            return;
        }
        std::size_t visited = 0;
        std::size_t emitted_flows = 0;
        const std::size_t total = data_flows_.size();
        auto it = data_flows_.lower_bound(tcp_rr_cursor_);
        while (visited < total && emitted_flows < kTcpRetransmitScanLimit) {
            if (it == data_flows_.end()) {
                it = data_flows_.begin();
            }
            const auto rex = it->second.stream.retransmit_outstanding();
            if (!rex.empty()) {
                for (const auto& pkt : rex) {
                    ordinary_.send_esp_ipv6(pkt, it->second.class_c);
                }
                ++emitted_flows;
            }
            ++it;
            ++visited;
        }
        tcp_rr_cursor_ = (it == data_flows_.end()) ? 0 : it->first;
    }

    void handle_clear_ip(std::span<const std::uint8_t> pkt, bool class_c) {
        if (pkt.size() < 60 || (pkt[0] >> 4U) != 6 || pkt[6] != 6) {
            return;
        }
        const auto seg = decode_clear_tcp_normalized(pkt);
        if (!seg) {
            return;
        }

        const std::uint16_t local_port = seg->destination_port;
        const std::uint16_t remote_port = seg->source_port;
        const std::uint64_t slot = flow_slot(class_c, local_port, remote_port);

        if ((seg->flags & kTcpRst) != 0) {
            ++peer_reset_count_;
            last_peer_reset_at_ = std::chrono::steady_clock::now();
            if (auto it = data_flows_.find(slot); it != data_flows_.end()) {
                if (!it->second.is_probe && !it->second.is_control &&
                    it->second.socket_pair_handshake_received && ids_socket_pair_rx_ > 0) {
                    --ids_socket_pair_rx_;
                }
                data_flows_.erase(it);
            }
            if (ids_control_stream_ && ids_control_stream_->class_c == class_c &&
                ids_control_stream_->local_port == local_port &&
                ids_control_stream_->remote_port == remote_port) {
                reset_control_stream();
            }
            return;
        }

        update_stale_flow_tracking(class_c, *seg);

        if (ids_control_stream_ && ids_control_stream_->class_c == class_c &&
            ids_control_stream_->local_port == local_port &&
            ids_control_stream_->remote_port == remote_port) {
            TcpInbound in;
            try {
                in = ids_control_stream_->stream.accept(seg->normalized_bytes);
            } catch (const std::exception& e) {
                std::cerr << "WARN: IDS control TCP accept ignored: " << e.what() << "\n";
                return;
            }
            send_tcp_outbound(in.outbound, ids_control_stream_->class_c);
            if (!in.delivered.empty()) {
                handle_ids_control_bytes(in.delivered);
            }
            if (ids_control_stream_) {
                if (ids_control_stream_->stream.state() == TcpState::close_wait) {
                    try {
                        const auto fin = ids_control_stream_->stream.close_output();
                        if (!fin.empty()) {
                            ordinary_.send_esp_ipv6(fin, ids_control_stream_->class_c);
                        }
                    } catch (const std::exception& e) {
                        std::cerr << "WARN: control flow close_output failed: " << e.what() << "\n";
                    }
                }
                if (!is_active_tcp_state(ids_control_stream_->stream.state())) {
                    reset_control_stream();
                }
            }
            return;
        }

        auto it = data_flows_.find(slot);
        if (it == data_flows_.end()) {
            if ((seg->flags & kTcpSyn) != 0 && (seg->flags & kTcpAck) == 0) {
                accept_passive_syn(class_c, *seg);
                return;
            }
            send_reactive_rst(class_c, *seg);
            return;
        }

        IdsDataFlow& flow = it->second;
        TcpInbound in;
        try {
            in = flow.stream.accept(seg->normalized_bytes);
        } catch (const std::exception& e) {
            std::cerr << "WARN: data flow TCP accept ignored: " << e.what() << "\n";
            return;
        }
        send_tcp_outbound(in.outbound, flow.class_c);
        if (!in.delivered.empty() ||
            (flow.is_probe && flow.stream.state() == TcpState::established) ||
            (flow.is_control && flow.stream.state() == TcpState::established)) {
            on_flow_tcp_event(slot, flow, in.delivered);
        }
        auto after_it = data_flows_.find(slot);
        if (after_it != data_flows_.end()) {
            IdsDataFlow& cur = after_it->second;
            if (cur.stream.state() == TcpState::close_wait) {
                try {
                    const auto fin = cur.stream.close_output();
                    if (!fin.empty()) {
                        ordinary_.send_esp_ipv6(fin, cur.class_c);
                    }
                } catch (const std::exception& e) {
                    std::cerr << "WARN: data flow close_output failed: " << e.what() << "\n";
                }
            }
            if (!is_active_tcp_state(cur.stream.state())) {
                if (!cur.is_probe && !cur.is_control &&
                    cur.socket_pair_handshake_received && ids_socket_pair_rx_ > 0) {
                    --ids_socket_pair_rx_;
                }
                data_flows_.erase(after_it);
            }
        }
    }

    void fire_proactive_stale_resets(bool include_class_c, std::size_t reset_budget) {
        const std::uint64_t now = now_ms();
        if (now - last_proactive_reset_ms_ < kStaleResetRateLimitMs) {
            return;
        }
        auto* ertm = ordinary_.ordinary_transport();
        if (ertm != nullptr && (ertm->pending_count() > kStaleResetPendingLimit ||
                                ertm->outstanding_count() > kStaleResetOutstandingLimit)) {
            return;
        }
        last_proactive_reset_ms_ = now;

        std::size_t fired = 0;
        std::vector<std::uint64_t> to_erase;
        for (const auto& [key, entry] : seeded_stale_flows_) {
            if (!include_class_c && entry.class_c) {
                continue;
            }
            if (seen_this_session_.contains(key) || matches_active_flow(key)) {
                continue;
            }
            if (fired + 2 > reset_budget) {
                break;
            }
            std::vector<std::uint8_t> opts;
            if (entry.peer_tsval >= 0) {
                opts = encode_tcp_ts_option(now_ms_u32(), static_cast<std::uint32_t>(entry.peer_tsval));
            }
            for (std::uint32_t offset : {0U, 1024U}) {
                auto rst = encode_ipv6_tcp(
                    entry.local_ip, entry.remote_ip, entry.local_port, entry.remote_port,
                    entry.peer_ack + offset, 0, kTcpRst, 0, 0, opts, {});
                ordinary_.send_esp_ipv6(rst, entry.class_c);
            }
            fired += 2;
            to_erase.push_back(key);
        }
        if (!to_erase.empty()) {
            for (const auto k : to_erase) {
                seeded_stale_flows_.erase(k);
                stale_flows_.erase(k);
            }
            stale_store_.save(stale_flows_);
            std::cout << "STALE FLOW RESET: fired " << fired << "\n";
        }
    }

    IdsAppMessageAllocator::Metadata send_data_on_flow(
        IdsDataFlow& flow, std::string_view service_name, std::span<const std::uint8_t> payload,
        std::uint8_t extra_flags = 0, std::string_view peer_response_id = {}) {
        const auto route = service_map_.route_outgoing(std::string(service_name));
        auto meta = allocator_.next_message();
        IdsAppMessage msg;
        msg.kind = IdsAppMessageKind::Data;
        msg.command = kIdsSocketPairData;
        msg.sequence = meta.sequence;
        msg.stream_id = route.stream_id;
        msg.flags = static_cast<std::uint8_t>(extra_flags | (route.include_topic ? kIdsAppFlagHasTopic : 0));
        msg.message_uuid = meta.message_uuid;
        if (!peer_response_id.empty()) {
            msg.peer_response_identifier = std::string(peer_response_id);
        }
        if (route.include_topic) {
            msg.topic = route.service_name;
        }
        msg.payload.assign(payload.begin(), payload.end());
        auto frame = encode_ids_app_message(msg);
        send_framed_socket_pair(flow, frame);
        return meta;
    }

    IdsAppMessageAllocator::Metadata send_protobuf_on_flow(
        IdsDataFlow& flow, std::string_view service_name, std::uint16_t protobuf_type,
        bool is_response, std::span<const std::uint8_t> payload, std::uint8_t extra_flags = 0,
        std::string_view peer_response_id = {}) {
        const auto route = service_map_.route_outgoing(std::string(service_name));
        auto meta = allocator_.next_message();
        IdsAppMessage msg;
        msg.kind = IdsAppMessageKind::Protobuf;
        msg.command = kIdsSocketPairProtobuf;
        msg.sequence = meta.sequence;
        msg.stream_id = route.stream_id;
        msg.flags = static_cast<std::uint8_t>(extra_flags | (route.include_topic ? kIdsAppFlagHasTopic : 0));
        msg.message_uuid = meta.message_uuid;
        if (!peer_response_id.empty()) {
            msg.peer_response_identifier = std::string(peer_response_id);
        }
        if (route.include_topic) {
            msg.topic = route.service_name;
        }
        msg.protobuf_type = protobuf_type;
        msg.protobuf_response = is_response;
        msg.payload.assign(payload.begin(), payload.end());
        auto frame = encode_ids_app_message(msg);
        send_framed_socket_pair(flow, frame);
        return meta;
    }

    [[nodiscard]] IdsDataFlow* find_nano_lane(bool class_c) {
        IdsDataFlow* fallback = nullptr;
        for (auto& [slot, flow] : data_flows_) {
            (void)slot;
            if (flow.is_probe || flow.is_control || !flow.nwsc_accepted ||
                flow.class_c != class_c || flow.stream.state() != TcpState::established) {
                continue;
            }
            const bool urgent = class_c ? (flow.service_name.find("Urgent-C") != std::string::npos ||
                                           nano_lane_is_class_c(flow.service_name))
                                        : (flow.service_name.find("Urgent-D") != std::string::npos ||
                                           nano_lane_is_class_d(flow.service_name));
            if (urgent) {
                if (flow.socket_pair_handshake_received) {
                    return &flow;
                }
                fallback = &flow;
            }
        }
        return fallback;
    }

    [[nodiscard]] IdsDataFlow* find_default_lane(bool class_c) {
        IdsDataFlow* fallback = nullptr;
        for (auto& [slot, flow] : data_flows_) {
            (void)slot;
            if (flow.is_probe || flow.is_control || !flow.nwsc_accepted ||
                flow.class_c != class_c || flow.stream.state() != TcpState::established) {
                continue;
            }
            if (flow.socket_pair_handshake_received) {
                return &flow;
            }
            if (fallback == nullptr) {
                fallback = &flow;
            }
        }
        return fallback;
    }

    [[nodiscard]] IdsDataFlow* find_appstore_lane() {
        IdsDataFlow* acct_handshaken = nullptr;
        IdsDataFlow* acct_any = nullptr;
        IdsDataFlow* def_handshaken = nullptr;
        IdsDataFlow* def_any = nullptr;
        for (auto& [slot, flow] : data_flows_) {
            (void)slot;
            if (flow.is_probe || flow.is_control || !flow.nwsc_accepted ||
                !flow.class_c || flow.stream.state() != TcpState::established) {
                continue;
            }
            if (flow.service_name.find("accountssync") != std::string::npos) {
                if (flow.socket_pair_handshake_received) acct_handshaken = &flow;
                else acct_any = &flow;
            } else if (flow.service_name.find("Default-Default-C") != std::string::npos) {
                if (flow.socket_pair_handshake_received) def_handshaken = &flow;
                else def_any = &flow;
            }
        }
        if (acct_handshaken) return acct_handshaken;
        if (acct_any) return acct_any;
        if (def_handshaken) return def_handshaken;
        return def_any;
    }

    [[nodiscard]] bool ids_control_ready() const noexcept { return ids_control_ready_; }
    [[nodiscard]] int ids_peer_max_pairing_version() const noexcept { return ids_peer_max_pairing_version_; }
    [[nodiscard]] std::size_t ids_socket_pair_rx() const noexcept { return ids_socket_pair_rx_; }
    [[nodiscard]] bool ids_data_started() const noexcept { return ids_data_started_; }
    [[nodiscard]] bool blt_mapped() const noexcept { return blt_mapped_; }
    [[nodiscard]] std::size_t peer_reset_count() const noexcept { return peer_reset_count_; }
    [[nodiscard]] std::chrono::steady_clock::time_point last_data_event_at() const noexcept {
        return last_data_event_at_;
    }
    [[nodiscard]] std::size_t active_data_flow_count() const noexcept {
        std::size_t n = 0;
        for (const auto& [slot, flow] : data_flows_) {
            (void)slot;
            if (!flow.is_probe && !flow.is_control && flow.nwsc_accepted &&
                flow.stream.state() == TcpState::established) {
                ++n;
            }
        }
        return n;
    }

private:
    struct NormalizedTcp {
        std::uint16_t source_port = 0;
        std::uint16_t destination_port = 0;
        std::uint32_t sequence = 0;
        std::uint32_t acknowledgement = 0;
        std::uint16_t flags = 0;
        std::size_t payload_size = 0;
        std::array<std::uint8_t, 16> source{};
        std::array<std::uint8_t, 16> destination{};
        std::vector<std::uint8_t> options;
        std::vector<std::uint8_t> normalized_bytes;
    };

    struct PendingNwscFlow {
        std::uint64_t slot = 0;
        std::uint64_t flow_id = 0;
    };

    [[nodiscard]] static bool is_active_tcp_state(TcpState s) noexcept {
        return s == TcpState::established || s == TcpState::syn_received || s == TcpState::syn_sent;
    }

    void reset_control_stream() noexcept {
        ids_control_stream_.reset();
        ids_control_open_ = false;
    }

    [[nodiscard]] static std::uint32_t now_ms_u32() noexcept {
        return static_cast<std::uint32_t>(now_ms() & 0xffffffffU);
    }

    [[nodiscard]] static std::uint64_t init_nwsc_sequence(const std::string& path) {
        const std::uint64_t clock_seed = NwscSequenceAllocator::apple_initial_seed(unix_ms(), steady_ns());
        const std::uint64_t seed = nwsc_sequence_choose_seed(clock_seed, nwsc_sequence_store_load(path));
        nwsc_sequence_store_save(path, nwsc_sequence_reserve_after(seed));
        return seed;
    }

    [[nodiscard]] static std::uint64_t flow_slot(bool class_c, std::uint16_t local_port,
                                                 std::uint16_t remote_port) noexcept {
        return (static_cast<std::uint64_t>(class_c ? 1U : 0U) << 32U) |
               (static_cast<std::uint64_t>(local_port) << 16U) |
               static_cast<std::uint64_t>(remote_port);
    }

    [[nodiscard]] std::uint16_t alloc_ephemeral_port() {
        for (int tries = 0; tries < 256; ++tries) {
            const std::uint16_t port = static_cast<std::uint16_t>(20000U + (random_u32() % 40000U));
            bool used = false;
            for (const auto& [slot, f] : data_flows_) {
                (void)slot;
                if (f.local_port == port) {
                    used = true;
                    break;
                }
            }
            if (ids_control_stream_ && ids_control_stream_->local_port == port) {
                used = true;
            }
            if (!used) {
                return port;
            }
        }
        return next_ephemeral_port_++;
    }

    [[nodiscard]] std::optional<NormalizedTcp> decode_clear_tcp_normalized(std::span<const std::uint8_t> pkt) const {
        auto try_decode = [](std::span<const std::uint8_t> cand, bool verify) -> std::optional<NormalizedTcp> {
            try {
                const auto seg = decode_ipv6_tcp(cand, verify);
                NormalizedTcp out;
                out.source_port = seg.source_port;
                out.destination_port = seg.destination_port;
                out.sequence = seg.sequence;
                out.acknowledgement = seg.acknowledgement;
                out.flags = seg.flags;
                out.payload_size = seg.payload.size();
                out.source = seg.source;
                out.destination = seg.destination;
                out.options = seg.options;
                out.normalized_bytes.assign(cand.begin(), cand.end());
                return out;
            } catch (const std::exception&) {
                return std::nullopt;
            }
        };

        if (pkt[8] == 0xfe || pkt[8] == 0xff) {
            return try_decode(pkt, false);
        }
        if (auto ok = try_decode(pkt, true)) {
            return ok;
        }
        for (bool swap_addrs : {false, true}) {
            for (bool toggle_class_byte : {false, true}) {
                if (!swap_addrs && !toggle_class_byte) {
                    continue;
                }
                std::vector<std::uint8_t> cand(pkt.begin(), pkt.end());
                if (swap_addrs) {
                    for (std::size_t i = 0; i < 16; ++i) {
                        std::swap(cand[8 + i], cand[24 + i]);
                    }
                }
                if (toggle_class_byte) {
                    cand[17] = (cand[17] == 0x0d) ? 0x0c : ((cand[17] == 0x0c) ? 0x0d : cand[17]);
                    cand[33] = (cand[33] == 0x0d) ? 0x0c : ((cand[33] == 0x0c) ? 0x0d : cand[33]);
                }
                if (auto ok = try_decode(cand, true)) {
                    return ok;
                }
            }
        }
        return try_decode(pkt, false);
    }

    [[nodiscard]] bool matches_active_flow(std::uint64_t stale_key) const noexcept {
        if (data_flows_.contains(stale_key)) {
            return true;
        }
        if (ids_control_stream_) {
            const auto ckey = stale_flow_key(
                ids_control_stream_->class_c, ids_control_stream_->local_port,
                ids_control_stream_->remote_port);
            if (ckey == stale_key) {
                return true;
            }
        }
        return false;
    }

    void update_stale_flow_tracking(bool class_c, const NormalizedTcp& seg) {
        const std::uint64_t key = stale_flow_key(class_c, seg.destination_port, seg.source_port);
        seen_this_session_.insert(key);
        const auto opts = parse_tcp_peer_options(seg.options);
        auto it = stale_flows_.find(key);
        const bool ack_changed = (it == stale_flows_.end() || it->second.peer_ack != seg.acknowledgement);
        StaleFlowEntry entry;
        entry.class_c = class_c;
        entry.local_port = seg.destination_port;
        entry.remote_port = seg.source_port;
        entry.local_ip = seg.destination;
        entry.remote_ip = seg.source;
        entry.peer_ack = seg.acknowledgement;
        entry.peer_seq = seg.sequence;
        entry.peer_tsval = opts.timestamp ? static_cast<std::int64_t>(*opts.timestamp)
                                          : (it != stale_flows_.end() ? it->second.peer_tsval : -1);
        stale_flows_[key] = entry;
        if (ack_changed || (seg.flags & kTcpPsh) != 0) {
            stale_store_.save(stale_flows_);
        }
    }

    void send_reactive_rst(bool class_c, const NormalizedTcp& seg) {
        if ((seg.flags & kTcpSyn) != 0 && (seg.flags & kTcpAck) == 0) {
            return;
        }
        auto* ertm = ordinary_.ordinary_transport();
        if (ertm != nullptr && (ertm->pending_count() > kStaleResetPendingLimit ||
                                ertm->outstanding_count() > kStaleResetOutstandingLimit)) {
            return;
        }
        const std::uint64_t now = now_ms();
        while (!reactive_rst_times_.empty() && now - reactive_rst_times_.front() > kReactiveRstWindowMs) {
            reactive_rst_times_.pop_front();
        }
        if (reactive_rst_times_.size() >= kReactiveRstWindowCap) {
            return;
        }
        reactive_rst_times_.push_back(now);

        const auto opts = parse_tcp_peer_options(seg.options);
        std::vector<std::uint8_t> reply_opts;
        if (opts.timestamp) {
            reply_opts = encode_tcp_ts_option(now_ms_u32(), *opts.timestamp);
        }
        const bool has_ack = (seg.flags & kTcpAck) != 0;
        const std::uint32_t seq = has_ack ? seg.acknowledgement : 0;
        const std::uint32_t syn_fin =
            ((seg.flags & kTcpSyn) != 0 ? 1U : 0U) + ((seg.flags & kTcpFin) != 0 ? 1U : 0U);
        const std::uint32_t ack = has_ack
                                      ? 0U
                                      : static_cast<std::uint32_t>(seg.sequence + seg.payload_size + syn_fin);
        const std::uint16_t flags = has_ack ? kTcpRst : static_cast<std::uint16_t>(kTcpRst | kTcpAck);
        auto rst = encode_ipv6_tcp(
            seg.destination, seg.source, seg.destination_port, seg.source_port,
            seq, ack, flags, 0, 0, reply_opts, {});
        ordinary_.send_esp_ipv6(rst, class_c);
    }

    void send_tcp_outbound(const std::vector<std::vector<std::uint8_t>>& pkts, bool class_c) {
        for (const auto& p : pkts) {
            ordinary_.send_esp_ipv6(p, class_c);
        }
    }

    [[nodiscard]] bool has_in_flight_probe(bool class_c, std::uint16_t target_port) const noexcept {
        for (const auto& [slot, f] : data_flows_) {
            (void)slot;
            if (f.is_probe && f.class_c == class_c && f.probe_target_port == target_port &&
                is_active_tcp_state(f.stream.state())) {
                return true;
            }
        }
        return false;
    }

    void launch_key_probe(bool class_c, std::uint16_t target_port) {
        const std::uint16_t local_port = alloc_ephemeral_port();
        const auto& local_ip = class_c ? ordinary_.quartet().init_c : ordinary_.quartet().init_d;
        const auto& remote_ip = class_c ? ordinary_.quartet().resp_c : ordinary_.quartet().resp_d;
        const std::uint64_t slot = flow_slot(class_c, local_port, target_port);

        IdsDataFlow flow(
            next_flow_id_++, class_c, local_port, target_port,
            TcpStream::active(local_ip, remote_ip, local_port, target_port, random_u32()));
        flow.is_probe = true;
        flow.probe_target_port = target_port;
        const auto syn = flow.stream.start_active_open();
        ordinary_.send_esp_ipv6(syn, class_c);
        data_flows_.emplace(slot, std::move(flow));
    }

    void launch_ids_control_channel() {
        const std::uint16_t local_port = alloc_ephemeral_port();
        const std::uint64_t slot = flow_slot(false, local_port, kIdsControlPort);
        IdsDataFlow flow(
            next_flow_id_++, false, local_port, kIdsControlPort,
            TcpStream::active(
                ordinary_.quartet().init_d, ordinary_.quartet().resp_d,
                local_port, kIdsControlPort, random_u32()));
        flow.is_control = true;
        flow.service_name = "ids-control-channel";
        const auto syn = flow.stream.start_active_open();
        ordinary_.send_esp_ipv6(syn, false);
        data_flows_.emplace(slot, std::move(flow));
    }

    void accept_passive_syn(bool class_c, const NormalizedTcp& seg) {
        try {
            const std::uint64_t slot = flow_slot(class_c, seg.destination_port, seg.source_port);
            if (auto old = data_flows_.find(slot); old != data_flows_.end()) {
                if (!old->second.is_probe && !old->second.is_control &&
                    old->second.socket_pair_handshake_received && ids_socket_pair_rx_ > 0) {
                    --ids_socket_pair_rx_;
                }
                data_flows_.erase(old);
            }
            auto passive = accept_tcp_passive(seg.normalized_bytes, random_u32());
            ordinary_.send_esp_ipv6(passive.syn_ack, class_c);
            IdsDataFlow flow(
                next_flow_id_++, class_c, seg.destination_port, seg.source_port,
                std::move(passive.stream));
            data_flows_.emplace(slot, std::move(flow));
        } catch (const std::exception& e) {
            std::cerr << "WARN: passive SYN ignored: " << e.what() << "\n";
        }
    }

    void on_flow_tcp_event(std::uint64_t slot, IdsDataFlow& flow, std::span<const std::uint8_t> bytes) {
        if (flow.is_probe) {
            if (!flow.nwsc_accepted && flow.stream.state() == TcpState::established) {
                flow.nwsc_accepted = true;
                try {
                    const auto& init_ip = flow.class_c ? ordinary_.quartet().init_c
                                                       : ordinary_.quartet().init_d;
                    auto probe_hs = NwscHandshake::derive(
                        as_bytes(flow.class_c ? "IDS-CLASS-C" : "IDS-CLASS-D"),
                        init_ip, nwsc_seq_);
                    const auto [seq, frame] = probe_hs.start_key_probe(flow.probe_target_port);
                    (void)seq;
                    send_tcp_outbound(flow.stream.send(frame), flow.class_c);
                } catch (const std::exception& e) {
                    std::cerr << "WARN: NWSC key probe send failed: " << e.what() << "\n";
                }
            }
            if (!bytes.empty()) {
                try {
                    for (const auto& frame : flow.nwsc_splitter.push(bytes)) {
                        const auto msg = decode_nwsc_message(frame);
                        if (msg.kind == NwscMessage::Kind::Feedback) {
                            verified_probe_feedback_[{flow.probe_target_port, flow.class_c}] = msg.feedback;
                            apply_reverse_probe_feedback(flow.class_c, msg.feedback);
                            const auto fin = flow.stream.close_output();
                            if (!fin.empty()) {
                                ordinary_.send_esp_ipv6(fin, flow.class_c);
                            }
                        }
                    }
                } catch (const std::exception& e) {
                    std::cerr << "WARN: NWSC probe RX failed: " << e.what() << "\n";
                }
            }
            return;
        }

        if (flow.is_control) {
            if (!flow.socket_pair_handshake_sent && flow.stream.state() == TcpState::established) {
                flow.socket_pair_handshake_sent = true;
                std::array<std::uint8_t, 16> req_uuid{};
                fill_random_bytes(req_uuid);
                const auto priv = sha256_concat("IDS-CLASS-D", ordinary_.quartet().init_d);
                const auto req = encode_nwsc_normal_start_request(
                    kIdsControlPort, nwsc_seq_.next(), req_uuid, "ids-control-channel", priv);
                send_tcp_outbound(flow.stream.send(req), flow.class_c);
            }
            if (!bytes.empty() && !flow.nwsc_accepted) {
                std::size_t consumed = 0;
                try {
                    while (consumed < bytes.size() && !flow.nwsc_accepted) {
                        auto frames = flow.nwsc_splitter.push(bytes.subspan(consumed, 1));
                        ++consumed;
                        for (const auto& frame : frames) {
                            const auto msg = decode_nwsc_message(frame);
                            if (msg.kind == NwscMessage::Kind::Feedback &&
                                (msg.feedback.flags & kNwscFeedbackAccepted) != 0) {
                                flow.nwsc_accepted = true;
                                std::cout << "NWSC: CONTROL_SERVICE_ACCEPTED\n";
                            }
                        }
                    }
                } catch (const std::exception& e) {
                    std::cerr << "WARN: NWSC control RX failed: " << e.what() << "\n";
                    return;
                }
                if (flow.nwsc_accepted) {
                    promote_control_flow(slot);
                    if (consumed < bytes.size() && ids_control_stream_) {
                        handle_ids_control_bytes(bytes.subspan(consumed));
                    }
                }
            }
            return;
        }

        if (bytes.empty()) {
            return;
        }

        if (!flow.nwsc_accepted && flow.nwsc_splitter.buffered() == 0 &&
            looks_like_ids_socket_pair_frame(bytes)) {
            flow.nwsc_accepted = true;
        }

        if (!flow.nwsc_accepted) {
            std::size_t consumed = 0;
            bool promoted_to_control = false;
            while (consumed < bytes.size() && !flow.nwsc_accepted) {
                std::vector<std::vector<std::uint8_t>> frames;
                try {
                    frames = flow.nwsc_splitter.push(bytes.subspan(consumed, 1));
                } catch (const std::exception& e) {
                    std::cerr << "WARN: NWSC incoming splitter failed: " << e.what() << "\n";
                    return;
                }
                ++consumed;
                for (const auto& frame : frames) {
                    NwscMessage msg;
                    try {
                        msg = decode_nwsc_message(frame);
                    } catch (const std::exception& e) {
                        std::cerr << "WARN: NWSC incoming decode failed: " << e.what() << "\n";
                        continue;
                    }
                    if (msg.kind == NwscMessage::Kind::NormalStart && !msg.normal.service_name.empty()) {
                        flow.service_name = msg.normal.service_name;
                    }
                    if (msg.kind == NwscMessage::Kind::Feedback) {
                        continue;
                    }
                    auto& hs = flow.class_c ? nwsc_c_ : nwsc_d_;
                    auto& pending_q = flow.class_c ? pending_nwsc_c_ : pending_nwsc_d_;
                    NwscIncomingResult res;
                    try {
                        res = hs.receive_incoming_request(msg, true);
                    } catch (const std::exception& e) {
                        std::cerr << "WARN: NWSC incoming request failed: " << e.what() << "\n";
                        continue;
                    }
                    if (res.disposition == NwscIncomingDisposition::waiting_for_remote_key) {
                        pending_q.push_back(PendingNwscFlow{slot, flow.flow_id});
                        const auto fb_it = find_cached_feedback(flow.local_port, flow.class_c);
                        if (fb_it) {
                            if (apply_reverse_probe_feedback(flow.class_c, *fb_it, slot)) {
                                promoted_to_control = true;
                                break;
                            }
                        } else {
                            if (!res.feedback.empty()) {
                                send_tcp_outbound(flow.stream.send(res.feedback), flow.class_c);
                            }
                            if (res.start_reverse_key_probe &&
                                !has_in_flight_probe(flow.class_c, flow.local_port)) {
                                launch_key_probe(flow.class_c, flow.local_port);
                            }
                        }
                    } else {
                        if (!res.feedback.empty()) {
                            send_tcp_outbound(flow.stream.send(res.feedback), flow.class_c);
                        }
                        if (res.disposition == NwscIncomingDisposition::accepted) {
                            if (accept_incoming_data_flow(slot, flow)) {
                                promoted_to_control = true;
                                break;
                            }
                        }
                    }
                }
                if (promoted_to_control) {
                    break;
                }
            }
            if (promoted_to_control) {
                if (consumed < bytes.size() && ids_control_stream_) {
                    handle_ids_control_bytes(bytes.subspan(consumed));
                }
                return;
            }
            if (flow.nwsc_accepted && consumed < bytes.size()) {
                process_socket_pair_bytes(flow, bytes.subspan(consumed));
            }
            return;
        }

        process_socket_pair_bytes(flow, bytes);
    }

    bool apply_reverse_probe_feedback(bool class_c, const NwscFeedback& feedback,
                                      std::optional<std::uint64_t> watch_slot = std::nullopt) {
        auto& hs = class_c ? nwsc_c_ : nwsc_d_;
        auto& pending_q = class_c ? pending_nwsc_c_ : pending_nwsc_d_;
        std::vector<NwscIncomingResult> results;
        try {
            results = hs.receive_key_probe_feedback(feedback);
        } catch (const std::exception& e) {
            std::cerr << "WARN: NWSC key probe feedback failed: " << e.what() << "\n";
            return false;
        }
        bool watch_promoted = false;
        for (const auto& res : results) {
            if (pending_q.empty()) {
                break;
            }
            const PendingNwscFlow entry = pending_q.front();
            pending_q.pop_front();
            auto it = data_flows_.find(entry.slot);
            if (it == data_flows_.end() || it->second.flow_id != entry.flow_id ||
                it->second.nwsc_accepted) {
                continue;
            }
            IdsDataFlow& f = it->second;
            if (!res.feedback.empty()) {
                send_tcp_outbound(f.stream.send(res.feedback), f.class_c);
            }
            if (res.disposition == NwscIncomingDisposition::accepted) {
                const bool promoted = accept_incoming_data_flow(entry.slot, f);
                if (promoted && watch_slot && entry.slot == *watch_slot) {
                    watch_promoted = true;
                }
            }
        }
        return watch_promoted;
    }

    [[nodiscard]] std::optional<NwscFeedback> find_cached_feedback(
        std::uint16_t local_port, bool class_c) const {
        if (auto it = verified_probe_feedback_.find({local_port, class_c});
            it != verified_probe_feedback_.end()) {
            return it->second;
        }
        for (std::uint16_t p : {kIdsDataPort, kIdsControlPort}) {
            if (auto it = verified_probe_feedback_.find({p, class_c});
                it != verified_probe_feedback_.end()) {
                return it->second;
            }
        }
        return std::nullopt;
    }

    bool accept_incoming_data_flow(std::uint64_t slot, IdsDataFlow& flow) {
        flow.nwsc_accepted = true;
        if (flow.service_name == "ids-control-channel") {
            promote_control_flow(slot);
            return true;
        }
        if (!flow.socket_pair_handshake_sent) {
            flow.socket_pair_handshake_sent = true;
            send_tcp_outbound(flow.stream.send(encode_ids_socket_pair_handshake(1)), flow.class_c);
        }
        return false;
    }

    void promote_control_flow(std::uint64_t slot) {
        auto it = data_flows_.find(slot);
        if (it == data_flows_.end()) {
            return;
        }
        ids_control_stream_ = std::make_unique<IdsDataFlow>(std::move(it->second));
        data_flows_.erase(it);
        ids_control_open_ = true;
        control_splitter_ = IdsControlFrameSplitter{};
        local_hello_sent_ = false;
        peer_hello_received_ = false;
        direct_msg_info_sent_ = false;

        IdsControlHello hello;
        hello.control_channel_version = "5";
        hello.product_name = "iPhone OS";
        hello.product_version = "26.6";
        hello.product_build_version = "23G71";
        hello.model = "iPhone18,1";
        hello.pairing_protocol_version = 26;
        hello.min_compatibility_version = 25;
        hello.max_compatibility_version = 26;
        hello.service_min_compatibility_version = 32;
        hello.capability_flags = 0x3ffULL | 0x800ULL;
        hello.device_unique_id = load_or_create_ids_device_uuid();
        fill_random_bytes(hello.instance_id);
        send_tcp_outbound(
            ids_control_stream_->stream.send(encode_ids_control_hello(hello)),
            ids_control_stream_->class_c);
        local_hello_sent_ = true;
    }

    void handle_ids_control_bytes(std::span<const std::uint8_t> bytes) {
        if (!ids_control_stream_) {
            return;
        }
        std::vector<std::vector<std::uint8_t>> frames;
        try {
            frames = control_splitter_.push(bytes);
        } catch (const std::exception& e) {
            std::cerr << "WARN: IDS control splitter failed: " << e.what() << "\n";
            control_splitter_ = IdsControlFrameSplitter{};
            return;
        }
        for (const auto& frame : frames) {
            if (frame.size() < 3) {
                continue;
            }
            const std::uint8_t type = frame[2];
            try {
                if (type == kIdsControlHello) {
                    const auto peer = decode_ids_control_hello(frame);
                    ids_peer_max_pairing_version_ =
                        peer.max_compatibility_version != 0
                            ? static_cast<int>(peer.max_compatibility_version)
                            : static_cast<int>(peer.pairing_protocol_version);
                    if (!direct_msg_info_sent_) {
                        direct_msg_info_sent_ = true;
                        send_tcp_outbound(
                            ids_control_stream_->stream.send(
                                encode_ids_control_direct_msg_info(IdsControlDirectMsgInfo{1, 0})),
                            ids_control_stream_->class_c);
                    }
                    peer_hello_received_ = true;
                    if (local_hello_sent_ && peer_hello_received_ && !ids_control_ready_) {
                        ids_control_ready_ = true;
                        std::cout << "IDS_CONTROL_READY: both sides' Hello exchanged.\n";
                    }
                } else if (type == kIdsControlSetup || type == kIdsControlDirectSetup) {
                    const auto setup = decode_ids_control_setup(frame);
                    if (setup.for_local_guid.empty()) {
                        const std::string key = setup.account + "|" + setup.service + "|" + setup.name;
                        if (!setup_channel_guids_.contains(key)) {
                            const std::string guid = random_uuid_v4();
                            setup_channel_guids_.emplace(key, guid);
                            IdsControlSetup reply = setup;
                            reply.remote_guid = guid;
                            reply.for_local_guid = setup.remote_guid;
                            send_tcp_outbound(
                                ids_control_stream_->stream.send(encode_ids_control_setup(reply)),
                                ids_control_stream_->class_c);
                        }
                    }
                }
            } catch (const std::exception& e) {
                std::cerr << "WARN: IDS control frame type=0x" << std::hex
                          << static_cast<unsigned>(type) << std::dec << " ignored: " << e.what() << "\n";
            }
        }
    }

    void send_framed_socket_pair(IdsDataFlow& flow, std::span<const std::uint8_t> frame) {
        if (frame.size() > kIdsAppFragmentFrameLimit) {
            const std::uint32_t frag_id = next_fragment_id_++;
            for (const auto& frag : fragment_ids_frame(frag_id, frame)) {
                send_tcp_outbound(flow.stream.send(frag), flow.class_c);
            }
        } else {
            send_tcp_outbound(flow.stream.send(frame), flow.class_c);
        }
    }

    void process_socket_pair_bytes(IdsDataFlow& flow, std::span<const std::uint8_t> bytes) {
        last_data_event_at_ = std::chrono::steady_clock::now();
        std::vector<IdsSocketPairFrame> frames;
        try {
            frames = flow.socket_pair_decoder.push(bytes);
        } catch (const std::exception& e) {
            std::cerr << "WARN: SocketPair stream decode failed: " << e.what() << "\n";
            flow.socket_pair_decoder.reset();
            return;
        }
        for (const auto& frame : frames) {
            try {
                const auto msg = decode_ids_app_message(frame);
                handle_decoded_app_message(flow, msg);
            } catch (const std::exception& e) {
                std::cerr << "WARN: IDS app message ignored: " << e.what() << "\n";
            }
        }
    }

    void handle_decoded_app_message(IdsDataFlow& flow, const IdsAppMessage& msg) {
        if (msg.kind == IdsAppMessageKind::KeepAlive) {
            send_tcp_outbound(flow.stream.send(encode_ids_keep_alive()), flow.class_c);
            return;
        }
        if (msg.kind == IdsAppMessageKind::Handshake) {
            flow.socket_pair_handshake_received = true;
            ++ids_socket_pair_rx_;
            ids_data_started_ = true;
            if (ids_socket_pair_rx_ >= 2 && !device_info_req_sent_) {
                send_device_info_request_if_needed();
            }
            if (!flow.lane_ready_emitted &&
                (nano_lane_is_class_c(flow.service_name) || nano_lane_is_class_d(flow.service_name) ||
                 flow.service_name.find("Urgent") != std::string::npos)) {
                flow.lane_ready_emitted = true;
                g_control_link.emit("ev=lane_ready class=" + std::string(flow.class_c ? "c" : "d") +
                                    " flow=" + std::to_string(flow.remote_port) +
                                    " service=" + flow.service_name);
            }
            if (!flow.socket_pair_handshake_sent) {
                flow.socket_pair_handshake_sent = true;
                send_tcp_outbound(flow.stream.send(encode_ids_socket_pair_handshake(1)), flow.class_c);
            }
            return;
        }
        if (msg.kind == IdsAppMessageKind::ServiceMap) {
            service_map_.accept_service_map(msg);
            if (msg.service_map_name.find("bulletindistributor") != std::string::npos) {
                blt_mapped_ = true;
            }
            g_control_link.emit("ev=service_map flow=" + std::to_string(flow.remote_port) +
                                " stream=" + std::to_string(msg.stream_id) +
                                " service=" + msg.service_map_name);
            return;
        }
        if (msg.kind == IdsAppMessageKind::Ack || msg.kind == IdsAppMessageKind::ExpiredAck) {
            const bool expired = (msg.kind == IdsAppMessageKind::ExpiredAck);
            g_control_link.emit("ev=app_ack flow=" + std::to_string(flow.remote_port) +
                                " seq=" + std::to_string(msg.sequence) +
                                " class=" + std::string(flow.class_c ? "c" : "d") +
                                (expired ? " expired=1" : ""));
            if (!expired && callbacks_.on_ack) {
                callbacks_.on_ack(flow.service_name, msg.sequence);
            }
            return;
        }
        if (msg.kind == IdsAppMessageKind::Fragment) {
            if (appstore_lane_port_ && flow.remote_port == *appstore_lane_port_ &&
                callbacks_.on_appstore_fragment_progress) {
                callbacks_.on_appstore_fragment_progress();
            }
            if (auto assembled = flow.fragment_reassembler.accept(msg)) {
                handle_decoded_app_message(flow, *assembled);
            }
            return;
        }
        if (msg.kind == IdsAppMessageKind::AppAck) {
            const auto route = service_map_.accept_incoming(msg, flow.service_name);
            if (route.advertisement) {
                send_tcp_outbound(
                    flow.stream.send(encode_ids_service_map(
                        route.advertisement->reason, route.advertisement->stream_id,
                        route.advertisement->service_name)),
                    flow.class_c);
            }
            return;
        }
        if (msg.kind != IdsAppMessageKind::Data && msg.kind != IdsAppMessageKind::Protobuf) {
            return;
        }

        const auto route = service_map_.accept_incoming(msg, flow.service_name);
        if (route.advertisement) {
            send_tcp_outbound(
                flow.stream.send(encode_ids_service_map(
                    route.advertisement->reason, route.advertisement->stream_id,
                    route.advertisement->service_name)),
                flow.class_c);
        }

        g_control_link.emit(
            "ev=app_rx flow=" + std::to_string(flow.remote_port) +
            " kind=" + std::string(msg.kind == IdsAppMessageKind::Protobuf ? "proto" : "data") +
            " service=" + route.service_name +
            " type=" + std::to_string(msg.protobuf_type) +
            " response=" + std::string(msg.protobuf_response ? "1" : "0") +
            " class=" + std::string(flow.class_c ? "c" : "d") +
            " seq=" + std::to_string(msg.sequence) +
            " flags=" + std::to_string(msg.flags) +
            " size=" + std::to_string(msg.payload.size()) +
            " hex=" + control_hex(msg.payload));

        auto* ertm = ordinary_.ordinary_transport();
        const std::size_t pending = ertm != nullptr ? ertm->pending_count() : 0;
        const std::size_t outstanding = ertm != nullptr ? ertm->outstanding_count() : 0;
        const bool critical = ids_ack_is_critical(route.service_name, flow.service_name);
        const bool busy = ids_ack_defers_under_pressure(pending, outstanding);
        if (!critical && busy) {
            std::cout << "IDS APP ACK SKIPPED: service=" << route.service_name
                      << " seq=" << msg.sequence << "\n";
        } else {
            send_tcp_outbound(flow.stream.send(encode_ids_ack(msg.sequence, false)), flow.class_c);
            if ((msg.flags & kIdsAppFlagWantsAppAck) != 0) {
                try {
                    const auto ack_meta = allocator_.next_app_ack_for_identifier(msg.message_uuid);
                    const auto outgoing = service_map_.route_outgoing(route.service_name);
                    send_tcp_outbound(
                        flow.stream.send(encode_ids_app_ack(
                            ack_meta.sequence, outgoing.stream_id,
                            ack_meta.peer_response_identifier,
                            outgoing.include_topic ? outgoing.service_name : std::string{})),
                        flow.class_c);
                } catch (const std::exception& e) {
                    std::cerr << "WARN: AppAck encode skipped: " << e.what() << "\n";
                }
            }
        }

        if (route.service_name == kTimeSyncService && msg.kind == IdsAppMessageKind::Data) {
            handle_timesync(flow, msg.payload);
            return;
        }
        if (route.service_name == kIdsCredentialsTopic && msg.kind == IdsAppMessageKind::Data) {
            initialize_device_info();
            try {
                if (auto reply = ids_device_info_->accept(msg.payload)) {
                    send_data_on_flow(flow, kIdsCredentialsTopic, *reply, kIdsAppFlagWantsAppAck);
                }
            } catch (const std::exception& e) {
                std::cerr << "WARN: IdsDeviceInfo accept failed: " << e.what() << "\n";
            }
            return;
        }

        if (callbacks_.on_app_message) {
            IdsAppMessage routed_copy = msg;
            routed_copy.topic = route.service_name;
            callbacks_.on_app_message(flow, routed_copy);
        }
    }

    void handle_timesync(IdsDataFlow& flow, std::span<const std::uint8_t> payload) {
        const int type = timesync_message_type(payload);
        if (type == static_cast<int>(TimeSyncMessage::request_state)) {
            for (const auto& reply : timesync_request_state_replies(host_time_zone())) {
                send_data_on_flow(flow, kTimeSyncService, reply, kIdsAppFlagWantsAppAck);
            }
        } else if (type == static_cast<int>(TimeSyncMessage::convert_bt_time)) {
            try {
                for (const auto& reply : timesync_clock_conversion_replies(payload, unix_ms(), steady_ns())) {
                    send_data_on_flow(flow, kTimeSyncService, reply, kIdsAppFlagWantsAppAck);
                }
            } catch (const std::exception& e) {
                std::cerr << "WARN: timesync clock conversion failed: " << e.what() << "\n";
            }
        }
    }

    OrdinaryLinkEngine& ordinary_;
    StaleFlowStore stale_store_;
    std::string nwsc_seq_path_;
    NwscSequenceAllocator nwsc_seq_;
    NwscHandshake nwsc_d_;
    NwscHandshake nwsc_c_;

    std::map<std::uint64_t, StaleFlowEntry> seeded_stale_flows_;
    std::map<std::uint64_t, StaleFlowEntry> stale_flows_;
    std::set<std::uint64_t> seen_this_session_;
    std::deque<std::uint64_t> reactive_rst_times_;
    std::uint64_t last_proactive_reset_ms_ = 0;

    std::unique_ptr<IdsDataFlow> ids_control_stream_;
    std::map<std::uint64_t, IdsDataFlow> data_flows_;
    std::deque<PendingNwscFlow> pending_nwsc_d_;
    std::deque<PendingNwscFlow> pending_nwsc_c_;
    std::map<std::pair<std::uint16_t, bool>, NwscFeedback> verified_probe_feedback_;
    std::map<std::string, std::string> setup_channel_guids_;
    IdsControlFrameSplitter control_splitter_;
    IdsServiceMapState service_map_;
    IdsAppMessageAllocator allocator_;

    IdsProtectionIdentity ids_protection_identity_{};
    std::unique_ptr<IdsDeviceInfoExchange> ids_device_info_;
    bool device_info_req_sent_ = false;

    bool probes_launched_ = false;
    bool control_open_started_ = false;
    bool ids_control_open_ = false;
    bool local_hello_sent_ = false;
    bool peer_hello_received_ = false;
    bool direct_msg_info_sent_ = false;
    bool ids_control_ready_ = false;
    bool blt_mapped_ = false;
    bool ids_data_started_ = false;
    int ids_peer_max_pairing_version_ = 0;
    std::size_t ids_socket_pair_rx_ = 0;
    std::uint64_t next_flow_id_ = 1;
    std::size_t peer_reset_count_ = 0;
    std::chrono::steady_clock::time_point last_peer_reset_at_{};
    std::chrono::steady_clock::time_point last_data_event_at_ = std::chrono::steady_clock::now();

    std::uint16_t next_ephemeral_port_ = 25000;
    std::uint32_t next_fragment_id_ = 1;
    std::uint64_t last_tcp_retransmit_ms_ = 0;
    std::uint64_t tcp_rr_cursor_ = 0;
    std::optional<std::uint16_t> appstore_lane_port_;
    Callbacks callbacks_;
};

// ---------------------------------------------------------------------------
// 7. Setup, App Store Sync, ControlLink & Persistent Session Driver
// ---------------------------------------------------------------------------

struct ActivationWorkerState {
    std::mutex mu;
    bool ready = false;
    ActivationRequestKind kind = ActivationRequestKind::session;
    ActivationProxyResult result;
};

class SessionOrchestrator {
public:
    SessionOrchestrator(HciLinkSession& hci, OrdinaryLinkEngine& ordinary,
                        IdsTransportMux& ids, const HostIdentity& host_id,
                        bool resume_encrypted, const AppStoreRun* appstore_run,
                        SetupCursor& cursor, std::chrono::steady_clock::time_point bond_epoch)
        : hci_(hci),
          ordinary_(ordinary),
          ids_(ids),
          host_identity_(host_id),
          resume_encrypted_(resume_encrypted),
          appstore_run_(appstore_run),
          cursor_(cursor),
          bond_epoch_(bond_epoch) {}

    void arm_control_link() { bind_control_link_dispatcher(); }
    [[nodiscard]] std::string& exit_why() noexcept { return exit_why_; }

    template <typename StageLoopFn>
    int run(StageLoopFn&& await_stage) {
        ids_.initialize_device_info();

        if (!run_ids_bootstrap(await_stage)) {
            if (g_quit_requested) {
                exit_why_ = "quit";
                return 0;
            }
            if (hci_.peer_disconnected()) {
                exit_why_ = "peer_disconnected";
                return 75;
            }
            exit_why_ = "bootstrap_failed";
            return 1;
        }

        if (appstore_run_ != nullptr) {
            appstore_sync_ = std::make_unique<AppStoreAccountSync>(
                appstore_run_->username, appstore_run_->mode);
        }

        bind_ids_callbacks();
        bind_control_link_dispatcher();

        data_stage_start_ = std::chrono::steady_clock::now();
        last_ack_progress_count_ = ordinary_.ordinary_transport()
                                       ? ordinary_.ordinary_transport()->acknowledgement_progress_count()
                                       : 0;
        last_ack_progress_at_ = data_stage_start_;

        const auto stage_budget = g_persistent_mode ? std::chrono::milliseconds(480000)
                                                    : std::chrono::minutes(30);

        await_stage(stage_budget, [this]() { return evaluate_stage_done(); });

        if (activation_worker_.joinable()) {
            activation_worker_.request_stop();
            activation_worker_.join();
        }

        if (appstore_sync_ != nullptr && !appstore_done_ && !appstore_failed_ && !hci_.peer_disconnected()) {
            std::cerr << "APPSTORE SYNC: FAILED not-completed-before-stage-end.\n";
        }

        return compute_exit_code();
    }

private:
    struct EarlyNanoEvent {
        std::string lane_service;
        IdsAppMessage message;
    };

    template <typename StageLoopFn>
    bool run_ids_bootstrap(StageLoopFn&& await_stage) {
        const auto phase_start = std::chrono::steady_clock::now();
        const auto timeout = resume_encrypted_ ? std::chrono::seconds(45) : std::chrono::seconds(120);
        const bool ok = await_stage(timeout, [&]() {
            ids_.tick_bootstrap(phase_start);
            return ids_.ids_control_ready() || g_quit_requested;
        });
        if (g_quit_requested) {
            return false;
        }
        if (ok && ids_.ids_control_ready()) {
            try {
                if (!cursor_.ids_auth_consumed) {
                    cursor_ = mark_ids_authentication_accepted(cursor_);
                }
                if (static_cast<int>(cursor_.state) < static_cast<int>(SetupState::ids_control_ready)) {
                    cursor_ = advance_setup(cursor_, SetupState::ids_control_ready);
                }
            } catch (const std::exception& e) {
                std::cerr << "WARN: SetupCursor ids_control_ready failed: " << e.what() << "\n";
            }
            return true;
        }
        if (resume_encrypted_ && !hci_.peer_disconnected() && ids_.active_data_flow_count() >= 3) {
            std::cout << "IDS BOOTSTRAP: paired reconnect proceeding on active data lanes\n";
            try {
                if (!cursor_.ids_auth_consumed) {
                    cursor_ = mark_ids_authentication_accepted(cursor_);
                }
                if (static_cast<int>(cursor_.state) < static_cast<int>(SetupState::ids_control_ready)) {
                    cursor_ = advance_setup(cursor_, SetupState::ids_control_ready);
                }
            } catch (const std::exception& e) {
                std::cerr << "WARN: SetupCursor resume fallback failed: " << e.what() << "\n";
            }
            return true;
        }
        return !hci_.peer_disconnected() && ids_.ids_control_ready();
    }

    void bind_ids_callbacks() {
        IdsTransportMux::Callbacks cb;
        cb.on_ack = [this](const std::string& lane_service, std::uint32_t seq) {
            if (nano_started_) {
                try {
                    execute_nano_actions(nano_setup_.on_ack(lane_service, seq));
                } catch (const std::exception& e) {
                    std::cerr << "WARN: NanoSetup on_ack failed: " << e.what() << "\n";
                }
            }
        };
        cb.on_app_message = [this](IdsDataFlow& flow, const IdsAppMessage& msg) {
            on_app_message(flow, msg);
        };
        cb.on_appstore_fragment_progress = [this]() {
            appstore_reply_progress_at_ = std::chrono::steady_clock::now();
        };
        ids_.set_callbacks(std::move(cb));
    }

    void bind_control_link_dispatcher() {
        g_control_dispatch = [this]() {
            for (const auto& cmd : g_control_link.take_commands()) {
                dispatch_control_command(cmd);
            }
        };
    }

    void dispatch_control_command(const ControlCommand& cmd) {
        if (cmd.name == "ping") {
            g_control_link.emit("ev=pong");
            return;
        }
        if (cmd.name == "note") {
            const auto it = cmd.params.find("text");
            std::cout << "CONTROL NOTE: " << (it != cmd.params.end() ? it->second : "") << "\n";
            return;
        }
        if (cmd.name == "ld") {
            const auto type_it = cmd.params.find("type");
            if (type_it == cmd.params.end()) {
                g_control_link.emit("ev=err cmd=ld why=missing_params");
                return;
            }
            const auto ld_type = parse_int(type_it->second, 0, 255);
            std::vector<std::uint8_t> val;
            const auto val_it = cmd.params.find("value");
            const bool hex_ok = (val_it == cmd.params.end()) || control_parse_hex(val_it->second, val);
            if (!ld_type || !hex_ok) {
                g_control_link.emit("ev=err cmd=ld why=invalid_params");
                return;
            }
            try {
                const std::uint16_t id = ordinary_.send_custom_link_director(*ld_type, val);
                g_control_link.emit("ev=ld_tx id=" + std::to_string(id) +
                                    " type=" + std::to_string(*ld_type) +
                                    " value=" + control_hex(val));
            } catch (const std::exception& e) {
                std::cerr << "WARN: cmd=ld failed: " << e.what() << "\n";
                g_control_link.emit("ev=err cmd=ld why=send_failed");
            }
            return;
        }
        if (cmd.name == "app") {
            const auto svc_it = cmd.params.find("service");
            const auto type_it = cmd.params.find("type");
            const auto hex_it = cmd.params.find("hex");
            if (svc_it == cmd.params.end() || type_it == cmd.params.end() || hex_it == cmd.params.end()) {
                g_control_link.emit("ev=err cmd=app why=missing_params");
                return;
            }
            const auto ptype = parse_int(type_it->second, 0, 65535);
            std::vector<std::uint8_t> payload;
            if (!ptype || !control_parse_hex(hex_it->second, payload)) {
                g_control_link.emit("ev=err cmd=app why=invalid_params");
                return;
            }
            bool use_class_c = true;
            if (const auto cls_it = cmd.params.find("class"); cls_it != cmd.params.end()) {
                if (cls_it->second == "d") use_class_c = false;
                else if (cls_it->second != "c") {
                    g_control_link.emit("ev=err cmd=app why=invalid_class");
                    return;
                }
            }
            auto* flow = ids_.find_nano_lane(use_class_c);
            if (flow == nullptr) {
                g_control_link.emit("ev=err cmd=app why=no_lane class=" +
                                    std::string(use_class_c ? "c" : "d"));
                return;
            }
            const auto meta = ids_.send_protobuf_on_flow(
                *flow, svc_it->second, static_cast<std::uint16_t>(*ptype), false, payload,
                kIdsAppFlagWantsAppAck);
            g_control_link.emit("ev=app_tx service=" + svc_it->second +
                                " type=" + std::to_string(*ptype) +
                                " class=" + std::string(use_class_c ? "c" : "d") +
                                " seq=" + std::to_string(meta.sequence));
            return;
        }
        if (cmd.name == "quit") {
            g_quit_requested = true;
            g_control_link.emit("ev=quit_ack");
            return;
        }
        if (cmd.name == "status") {
            const auto* lane_c = ids_.find_nano_lane(true);
            const auto* lane_d = ids_.find_nano_lane(false);
            const bool urgent_c = lane_c != nullptr && lane_c->socket_pair_handshake_received;
            const bool urgent_d = lane_d != nullptr && lane_d->socket_pair_handshake_received;
            g_control_link.emit(
                "ev=status persistent=" + std::string(g_persistent_mode ? "1" : "0") +
                " pass=" + std::to_string(g_current_pass) +
                " link_ready=" + std::string(ordinary_.link_ready() ? "1" : "0") +
                " urgent_c_ready=" + std::string(urgent_c ? "1" : "0") +
                " urgent_d_ready=" + std::string(urgent_d ? "1" : "0") +
                " blt_mapped=" + std::string(ids_.blt_mapped() ? "1" : "0") +
                " ids_data_active=" + std::to_string(ids_.active_data_flow_count()) +
                " peer_disconnected=" + std::string(hci_.peer_disconnected() ? "1" : "0"));
            return;
        }
        g_control_link.emit("ev=err cmd=" + cmd.name + " why=unknown_command");
    }

    void on_app_message(IdsDataFlow& flow, const IdsAppMessage& msg) {
        const std::string& service = msg.topic;
        if (appstore_sync_ != nullptr && service == kAccountSyncService &&
            msg.kind == IdsAppMessageKind::Data) {
            handle_appstore_reply(flow, msg);
            return;
        }
        if (service == kPbBridgeService && msg.kind == IdsAppMessageKind::Protobuf) {
            handle_pbbridge(msg);
            return;
        }
        if (paired_sync_is_service(service) && msg.kind == IdsAppMessageKind::Protobuf &&
            paired_sync_is_inbound_user_defaults(msg.protobuf_type)) {
            handle_paired_sync(msg);
            return;
        }
        if (appstore_sync_ == nullptr) {
            const bool is_urgent_nano =
                service.empty() &&
                (nano_lane_is_class_c(flow.service_name) || nano_lane_is_class_d(flow.service_name));
            if (nano_topic_is_registry(service) || is_urgent_nano) {
                if (!nano_started_) {
                    if (early_nano_events_.size() < kEarlyNanoBufferCap) {
                        early_nano_events_.push_back(EarlyNanoEvent{flow.service_name, msg});
                    }
                } else {
                    try {
                        execute_nano_actions(nano_setup_.on_message(flow.service_name, msg));
                        check_nano_is_setup_observed();
                        if (setup_drive_.activation_confirmed && !setup_drive_.language_sent &&
                            !nano_setup_.watch_preferred_languages().empty() &&
                            !nano_setup_.watch_current_user_locale().empty()) {
                            execute_setup_step(resume_setup(setup_drive_));
                        }
                    } catch (const std::exception& e) {
                        std::cerr << "WARN: NanoSetup message handling failed: " << e.what() << "\n";
                    }
                }
            }
        }
    }

    void maybe_start_nano_setup(std::chrono::steady_clock::time_point now) {
        if (appstore_sync_ != nullptr || nano_started_) {
            return;
        }
        auto* lane_d = ids_.find_nano_lane(false);
        auto* lane_c = ids_.find_nano_lane(true);
        if (lane_d == nullptr || lane_c == nullptr) {
            return;
        }
        if (!nano_eligible_at_) {
            nano_eligible_at_ = now;
        }
        auto* ertm = ordinary_.ordinary_transport();
        const std::size_t pending = ertm != nullptr ? ertm->pending_count() : 0;
        const std::size_t outstanding = ertm != nullptr ? ertm->outstanding_count() : 0;
        const auto eligible_elapsed = now - *nano_eligible_at_;
        const auto stage_elapsed = now - data_stage_start_;
        const bool ready_gate =
            (eligible_elapsed > std::chrono::seconds(2) && pending <= 8 && outstanding <= 8) ||
            (stage_elapsed > std::chrono::seconds(25));
        if (!ready_gate) {
            return;
        }

        nano_started_ = true;
        nano_started_at_ = now;
        try {
            if (!cursor_.ids_auth_consumed) {
                cursor_ = mark_ids_authentication_accepted(cursor_);
            }
            if (static_cast<int>(cursor_.state) < static_cast<int>(SetupState::ids_control_ready)) {
                cursor_ = advance_setup(cursor_, SetupState::ids_control_ready);
            }
            cursor_ = mark_ids_device_info_exchanged(cursor_);
            cursor_ = advance_setup(cursor_, SetupState::ids_data_ready);
        } catch (const std::exception& e) {
            std::cerr << "WARN: SetupCursor ids_data_ready failed: " << e.what() << "\n";
        }
        ids_.send_device_info_request_if_needed();

        for (const auto& ev : early_nano_events_) {
            try {
                execute_nano_actions(nano_setup_.on_message(ev.lane_service, ev.message));
            } catch (const std::exception& e) {
                std::cerr << "WARN: early NanoSetup event failed: " << e.what() << "\n";
            }
        }
        early_nano_events_.clear();

        const int watch_ver = ids_.ids_peer_max_pairing_version() > 0
                                  ? ids_.ids_peer_max_pairing_version()
                                  : 25;
        try {
            execute_nano_actions(nano_setup_.start(watch_ver));
            check_nano_is_setup_observed();
        } catch (const std::exception& e) {
            std::cerr << "WARN: NanoSetup start failed: " << e.what() << "\n";
        }
    }

    void execute_nano_actions(const std::vector<NanoSetupAction>& actions) {
        for (const auto& act : actions) {
            switch (act.type) {
                case NanoSetupAction::Type::send_compat_check: {
                    if (auto* lane_d = ids_.find_nano_lane(false)) {
                        const auto mode = static_cast<RegistryPairingMode>(act.compat_state);
                        const auto payload = encode_pairing_mode_request(
                            pairing_mode_runtime(mode, act.watch_pairing_version));
                        const auto meta = ids_.send_protobuf_on_flow(
                            *lane_d, kNanoClassDTopic, kRegistryPairingModeType, false, payload, 0);
                        nano_setup_.note_sent(act.type, meta.sequence);
                        nano_last_send_at_ = std::chrono::steady_clock::now();
                    }
                    break;
                }
                case NanoSetupAction::Type::send_phone_snapshot: {
                    if (auto* lane_c = ids_.find_nano_lane(true)) {
                        const auto payload = encode_phone_full_snapshot(
                            host_identity_.address, static_cast<std::uint64_t>(unix_ms()));
                        const auto meta = ids_.send_protobuf_on_flow(
                            *lane_c, kNanoClassCTopic, kRegistryPropertiesChanged, false, payload, 0);
                        snapshot_sent_at_ = std::chrono::steady_clock::now();
                        nano_last_send_at_ = *snapshot_sent_at_;
                        nano_setup_.note_sent(act.type, meta.sequence);
                    }
                    break;
                }
                case NanoSetupAction::Type::send_property_request: {
                    if (auto* lane_c = ids_.find_nano_lane(true)) {
                        nano_request_forced_ = true;
                        const auto payload = encode_registry_property_request();
                        const auto meta = ids_.send_protobuf_on_flow(
                            *lane_c, kNanoClassCTopic, kRegistryPropertyRequest, false, payload,
                            kIdsAppFlagExpectsPeerResponse);
                        nano_setup_.note_sent(act.type, meta.sequence);
                        nano_last_send_at_ = std::chrono::steady_clock::now();
                    }
                    break;
                }
                case NanoSetupAction::Type::send_phone_response: {
                    if (auto* lane_c = ids_.find_nano_lane(true)) {
                        const auto payload = encode_phone_property_response(host_identity_.address);
                        const auto meta = ids_.send_protobuf_on_flow(
                            *lane_c, kNanoClassCTopic, kRegistryPropertyRequest, true, payload,
                            0, act.response_identifier);
                        nano_setup_.note_sent(act.type, meta.sequence);
                        nano_last_send_at_ = std::chrono::steady_clock::now();
                    }
                    break;
                }
                case NanoSetupAction::Type::transport_complete:
                    commit_is_paired_and_start_activation();
                    break;
            }
        }
    }

    void commit_is_paired_and_start_activation() {
        if (nano_committed_) {
            return;
        }
        std::cout << "NANO SETUP PASS: PAIRING_TRANSPORT_COMPLETE; Watch identity validated; "
                     "IsPaired/activation attempted=false.\n";
        try {
            cursor_ = advance_setup(cursor_, SetupState::initial_properties_received);
            cursor_ = advance_setup(cursor_, SetupState::ready_to_commit_is_paired);
            cursor_ = prepare_is_paired_commit(cursor_, true);
            cursor_ = confirm_is_paired_commit(cursor_, true);
        } catch (const std::exception& e) {
            std::cerr << "WARN: SetupCursor commit failed: " << e.what() << "\n";
        }
        std::cout << "COMMIT IS PAIRED AUTHORIZED: explicit commit authorization=true; "
                     "starting post-commit setup & activation.\n";

        if (!snapshot_sent_at_) {
            if (auto* lane_c = ids_.find_nano_lane(true)) {
                const auto payload = encode_phone_full_snapshot(
                    host_identity_.address, static_cast<std::uint64_t>(unix_ms()));
                (void)ids_.send_protobuf_on_flow(
                    *lane_c, kNanoClassCTopic, kRegistryPropertiesChanged, false, payload, 0);
                snapshot_sent_at_ = std::chrono::steady_clock::now();
            }
        }

        try {
            setup_drive_ = resume_setup(setup_drive_).drive;
        } catch (const std::exception& e) {
            std::cerr << "WARN: resume_setup failed on commit: " << e.what() << "\n";
        }

        if (auto* lane_d = ids_.find_nano_lane(false)) {
            const int watch_ver = ids_.ids_peer_max_pairing_version() > 0
                                      ? ids_.ids_peer_max_pairing_version()
                                      : 25;
            const auto pm = encode_pairing_mode_request(
                pairing_mode_runtime(RegistryPairingMode::normal, watch_ver));
            (void)ids_.send_protobuf_on_flow(
                *lane_d, kNanoClassDTopic, kRegistryPairingModeType, false, pm, 0);
            try {
                setup_drive_ = note_pairing_mode_sent(setup_drive_).drive;
            } catch (const std::exception& e) {
                std::cerr << "WARN: note_pairing_mode_sent failed: " << e.what() << "\n";
            }
        } else {
            setup_drive_.pairing_mode_queued = false;
        }

        send_pbbridge_computed_timezone();
        send_pbbridge_language_and_locale_if_known();
        send_pbbridge_can_begin_activation();

        nano_committed_ = true;
        nano_last_send_at_ = std::chrono::steady_clock::now();
        last_permit_sent_at_ = nano_last_send_at_;
    }

    bool send_pbbridge_msg(PbBridgeKind kind, const PbBridgeMessage& msg, std::uint8_t flags,
                           std::string_view peer_resp_id = {}) {
        auto* flow = ids_.find_nano_lane(true);
        if (flow == nullptr) {
            flow = ids_.find_nano_lane(false);
        }
        if (flow == nullptr) {
            return false;
        }
        const auto encoded = encode_pbbridge(msg);
        const auto meta = ids_.send_protobuf_on_flow(
            *flow, kPbBridgeService, static_cast<std::uint16_t>(kind),
            pbbridge_is_response(kind), encoded, flags, peer_resp_id);
        if (kind == PbBridgeKind::prepare_initial_sync) {
            initial_sync_request_uuid_ = meta.message_uuid;
        }
        nano_last_send_at_ = std::chrono::steady_clock::now();
        return true;
    }

    void send_pbbridge_computed_timezone() {
        PbBridgeMessage msg;
        msg.kind = PbBridgeKind::computed_time_zone;
        msg.text = host_time_zone();
        if (send_pbbridge_msg(PbBridgeKind::computed_time_zone, msg, 0)) {
            try {
                setup_drive_ = note_time_zone_sent(setup_drive_).drive;
            } catch (const std::exception& e) {
                std::cerr << "WARN: note_time_zone_sent failed: " << e.what() << "\n";
            }
        } else {
            setup_drive_.time_zone_queued = false;
        }
    }

    void send_pbbridge_language_and_locale_if_known() {
        auto langs = nano_setup_.watch_preferred_languages();
        std::string locale = nano_setup_.watch_current_user_locale();
        if (langs.empty() || locale.empty()) {
            setup_drive_.language_queued = false;
            return;
        }
        PbBridgeMessage msg;
        msg.kind = PbBridgeKind::language_and_locale;
        msg.languages = langs;
        msg.text = locale;
        msg.primary = encode_locale_preferences(langs, locale);
        if (send_pbbridge_msg(PbBridgeKind::language_and_locale, msg, 0)) {
            try {
                setup_drive_ = note_language_sent(setup_drive_).drive;
            } catch (const std::exception& e) {
                std::cerr << "WARN: note_language_sent failed: " << e.what() << "\n";
            }
        } else {
            setup_drive_.language_queued = false;
        }
    }

    void send_pbbridge_can_begin_activation() {
        PbBridgeMessage msg;
        msg.kind = PbBridgeKind::can_begin_activation;
        if (send_pbbridge_msg(PbBridgeKind::can_begin_activation, msg, 0) &&
            setup_drive_.stage == ActivationStage::permit_pending) {
            try {
                setup_drive_ = note_permit_sent(setup_drive_).drive;
            } catch (const std::exception& e) {
                std::cerr << "WARN: note_permit_sent failed: " << e.what() << "\n";
            }
        }
    }

    void execute_setup_step(const SetupStep& step) {
        setup_drive_ = step.drive;
        for (const auto act : step.actions) {
            try {
                switch (act) {
                    case SetupAction::pairing_mode_normal:
                        if (auto* lane_d = ids_.find_nano_lane(false)) {
                            const int watch_ver = ids_.ids_peer_max_pairing_version() > 0
                                                      ? ids_.ids_peer_max_pairing_version()
                                                      : 25;
                            const auto pm = encode_pairing_mode_request(
                                pairing_mode_runtime(RegistryPairingMode::normal, watch_ver));
                            (void)ids_.send_protobuf_on_flow(
                                *lane_d, kNanoClassDTopic, kRegistryPairingModeType, false, pm, 0);
                            setup_drive_ = note_pairing_mode_sent(setup_drive_).drive;
                        } else {
                            setup_drive_.pairing_mode_queued = false;
                        }
                        break;
                    case SetupAction::computed_time_zone:
                        send_pbbridge_computed_timezone();
                        break;
                    case SetupAction::language_and_locale:
                        send_pbbridge_language_and_locale_if_known();
                        break;
                    case SetupAction::activation_permit:
                        send_pbbridge_can_begin_activation();
                        last_permit_sent_at_ = std::chrono::steady_clock::now();
                        break;
                    case SetupAction::pbbridge_normal: {
                        PbBridgeMessage msg;
                        msg.kind = PbBridgeKind::nano_registry_normal;
                        if (send_pbbridge_msg(PbBridgeKind::nano_registry_normal, msg, 0)) {
                            execute_setup_step(note_pbbridge_normal_sent(setup_drive_));
                        } else {
                            setup_drive_.normal_queued = false;
                        }
                        break;
                    }
                    case SetupAction::prepare_initial_sync: {
                        PbBridgeMessage buddy;
                        buddy.kind = PbBridgeKind::began_activating;
                        buddy.integer = kPbBridgeBuddyFinished;
                        (void)send_pbbridge_msg(PbBridgeKind::began_activating, buddy, 0);

                        if (auto* ps_flow = ids_.find_nano_lane(true)) {
                            const auto ps_payload = encode_paired_sync(
                                paired_sync_initial_sync_started(apple_reference_seconds()));
                            (void)ids_.send_protobuf_on_flow(
                                *ps_flow, kPairedSyncService, kPairedSyncUserDefaultsType, false,
                                ps_payload, kIdsAppFlagWantsAppAck);
                        }

                        PbBridgeMessage prep;
                        prep.kind = PbBridgeKind::prepare_initial_sync;
                        (void)send_pbbridge_msg(
                            PbBridgeKind::prepare_initial_sync, prep, kIdsAppFlagExpectsPeerResponse);
                        break;
                    }
                    case SetupAction::checkpoint_is_setup_confirmed:
                        cursor_ = advance_setup(cursor_, SetupState::is_setup_confirmed);
                        execute_setup_step(note_is_setup_checkpoint(setup_drive_));
                        break;
                    case SetupAction::send_paired_sync_completion:
                        send_paired_sync_completion();
                        break;
                    case SetupAction::checkpoint_paired_sync_complete:
                        cursor_ = advance_setup(cursor_, SetupState::paired_sync_complete);
                        execute_setup_step(note_paired_sync_checkpoint(setup_drive_));
                        break;
                    case SetupAction::send_ids_setup_completed:
                        execute_setup_step(note_ids_setup_completed(setup_drive_));
                        break;
                    case SetupAction::checkpoint_setup_complete:
                        cursor_ = advance_setup(cursor_, SetupState::setup_complete);
                        std::cout << "SETUP CURSOR: setup_complete\n";
                        execute_setup_step(note_setup_checkpoint(setup_drive_));
                        break;
                    case SetupAction::verify_clock_visible:
                        setup_clock_wait_ = true;
                        std::cout << "SETUP COMPLETE: waiting for the physical Clock observation; "
                                     "not verified by a send or ACK.\n";
                        setup_drive_ = note_clock_wait_started(setup_drive_).drive;
                        break;
                    case SetupAction::activation_https:
                    case SetupAction::send_activation_data:
                        break;
                }
            } catch (const std::exception& e) {
                std::cerr << "WARN: SetupAction failed: " << e.what() << "\n";
            }
        }
    }

    void send_paired_sync_completion() {
        auto* ps_flow = ids_.find_nano_lane(true);
        if (ps_flow == nullptr) {
            ps_flow = ids_.find_nano_lane(false);
        }
        if (ps_flow != nullptr) {
            const auto ps_bytes = encode_paired_sync(
                paired_sync_initial_sync_completion(apple_reference_seconds()));
            (void)ids_.send_protobuf_on_flow(
                *ps_flow, kPairedSyncService, kPairedSyncUserDefaultsType, false,
                ps_bytes, kIdsAppFlagWantsAppAck);
            std::cout << "PAIREDSYNC TX: domain=com.apple.pairedsync\n";

            const auto nps_bytes = encode_paired_sync(
                paired_sync_nanoprefsyncd_completion(apple_reference_seconds()));
            (void)ids_.send_protobuf_on_flow(
                *ps_flow, kPreferenceSyncService, kPairedSyncUserDefaultsType, false,
                nps_bytes, kIdsAppFlagWantsAppAck);
            std::cout << "PAIREDSYNC TX: domain=com.apple.nanoprefsyncd\n";
        }
        PbBridgeMessage prog;
        prog.kind = PbBridgeKind::update_sync_progress;
        prog.number = 1.0;
        prog.integer = 3;
        (void)send_pbbridge_msg(PbBridgeKind::update_sync_progress, prog, 0);
        std::cout << "POST-COMMIT TX: PBBridge UpdateSyncProgress\n";
        try {
            execute_setup_step(note_paired_sync_completion_sent(setup_drive_));
        } catch (const std::exception& e) {
            std::cerr << "WARN: note_paired_sync_completion_sent failed: " << e.what() << "\n";
        }
    }

    void check_nano_is_setup_observed() {
        if (nano_setup_.is_setup_observed() && !is_setup_noted_) {
            is_setup_noted_ = true;
            std::cout << "NANO RX: the Watch reported isSetup=true.\n";
            try {
                execute_setup_step(note_is_setup_observed(setup_drive_));
            } catch (const std::exception& e) {
                std::cerr << "WARN: note_is_setup_observed failed: " << e.what() << "\n";
            }
        }
    }

    void handle_pbbridge(const IdsAppMessage& msg) {
        try {
            const auto kind = static_cast<PbBridgeKind>(msg.protobuf_type);
            switch (kind) {
                case PbBridgeKind::proxy_activation: {
                    if (activation_worker_.joinable()) {
                        std::lock_guard<std::mutex> lk(activation_state_.mu);
                        if (!activation_state_.ready) {
                            return;
                        }
                        activation_worker_.join();
                    }
                    const auto pb = decode_pbbridge(kind, msg.payload);
                    const auto decoded = decode_activation_request(pb.primary);
                    const auto req_kind = classify_activation_request(
                        decoded.url,
                        activation_session_replied_ ? ActivationRequestKind::activation
                                                    : ActivationRequestKind::session);
                    activation_fetch_uuid_ =
                        (msg.flags & kIdsAppFlagExpectsPeerResponse) != 0 ? msg.message_uuid
                                                                          : std::string{};
                    activation_retry_archived_ = pb.primary;
                    activation_retry_kind_ = req_kind;
                    activation_attempts_ = 0;

                    const auto step_req = (req_kind == ActivationRequestKind::session)
                                              ? ActivationRequest::session
                                              : ActivationRequest::activation;
                    setup_drive_ = note_watch_activation_request(setup_drive_, step_req).drive;
                    std::cout << "ACTIVATION PROXY RX: kind="
                              << (req_kind == ActivationRequestKind::session ? "SESSION" : "ACTIVATION")
                              << " method=" << decoded.method << " url=" << decoded.url << "\n";
                    spawn_activation_worker(decoded, req_kind);
                    break;
                }
                case PbBridgeKind::began_activating:
                    std::cout << "ACTIVATION STATE: the Watch began activating.\n";
                    break;
                case PbBridgeKind::activation_succeeded: {
                    nano_activated_ = true;
                    g_activation_confirmed = true;
                    activation_retry_archived_.clear();
                    setup_activation_at_ = std::chrono::steady_clock::now();
                    std::cout << "ACTIVATION CONFIRMED: the Watch reported activation success.\n";
                    if (resume_encrypted_) {
                        std::cout << "PAIRED RECONNECT: activation is confirmed.\n";
                    }
                    cursor_ = advance_setup(cursor_, SetupState::activation_confirmed);
                    execute_setup_step(note_activation_confirmed(setup_drive_));
                    break;
                }
                case PbBridgeKind::language_status: {
                    const auto pb = decode_pbbridge(kind, msg.payload);
                    execute_setup_step(note_language_status(setup_drive_, static_cast<int>(pb.integer)));
                    break;
                }
                case PbBridgeKind::prepare_initial_sync_response: {
                    const bool correlated =
                        !initial_sync_request_uuid_.empty() &&
                        (msg.peer_response_identifier.empty() ||
                         ascii_case_equals(msg.peer_response_identifier, initial_sync_request_uuid_));
                    std::cout << "INITIAL SYNC RESPONSE RX: correlated=" << (correlated ? 1 : 0) << "\n";
                    if (correlated) {
                        execute_setup_step(note_initial_sync_prepared(setup_drive_));
                    }
                    break;
                }
                case PbBridgeKind::activation_failed:
                case PbBridgeKind::retry_activation: {
                    const auto pb = decode_pbbridge(kind, msg.payload);
                    std::cout << "ACTIVATION STATUS RX: type=" << msg.protobuf_type
                              << " text=" << safe_text(pb.text) << "\n";
                    break;
                }
                default:
                    break;
            }
        } catch (const std::exception& e) {
            std::cerr << "WARN: PBBridge type=" << msg.protobuf_type
                      << " ignored: " << e.what() << "\n";
        }
    }

    void spawn_activation_worker(ActivationHttpRequest req, ActivationRequestKind kind) {
        {
            std::lock_guard<std::mutex> lk(activation_state_.mu);
            activation_state_.ready = false;
            activation_state_.kind = kind;
            activation_state_.result = ActivationProxyResult{};
        }
        activation_worker_ = std::jthread([this, req = std::move(req), kind](std::stop_token) {
            auto res = execute_activation_https(req, kind);
            std::lock_guard<std::mutex> lk(activation_state_.mu);
            activation_state_.result = std::move(res);
            activation_state_.kind = kind;
            activation_state_.ready = true;
        });
    }

    void poll_activation_worker() {
        bool ready = false;
        ActivationRequestKind kind = ActivationRequestKind::session;
        ActivationProxyResult res;
        {
            std::lock_guard<std::mutex> lk(activation_state_.mu);
            if (activation_state_.ready) {
                ready = true;
                kind = activation_state_.kind;
                res = std::move(activation_state_.result);
                activation_state_.ready = false;
            }
        }
        if (!ready) {
            return;
        }
        if (activation_worker_.joinable()) {
            activation_worker_.join();
        }
        const auto step_req = (kind == ActivationRequestKind::session)
                                  ? ActivationRequest::session
                                  : ActivationRequest::activation;
        const char* kind_str = (kind == ActivationRequestKind::session) ? "SESSION" : "ACTIVATION";

        if (res.ok) {
            PbBridgeMessage reply;
            reply.kind = PbBridgeKind::proxy_activation;
            reply.primary = res.body;
            reply.secondary = res.archived_headers;
            reply.has_secondary = true;
            (void)send_pbbridge_msg(PbBridgeKind::proxy_activation, reply, 0, activation_fetch_uuid_);
            std::cout << "ACTIVATION PROXY TX: kind=" << kind_str
                      << " status=" << res.status_code
                      << " bodyBytes=" << res.body.size()
                      << " headersBytes=" << res.archived_headers.size()
                      << " redirects=" << res.redirects << " sent=1\n";
            try {
                setup_drive_ = note_activation_https_ok(setup_drive_, step_req).drive;
                setup_drive_ = note_activation_data_sent(setup_drive_, step_req).drive;
            } catch (const std::exception& e) {
                std::cerr << "WARN: activation state transition failed: " << e.what() << "\n";
            }
            if (kind == ActivationRequestKind::session) {
                activation_session_replied_ = true;
                send_pbbridge_can_begin_activation();
                last_permit_sent_at_ = std::chrono::steady_clock::now();
                std::cout << "ACTIVATION PERMIT RESENT after the SESSION reply.\n";
            }
        } else if (activation_attempts_ < 2 && !activation_retry_archived_.empty()) {
            ++activation_attempts_;
            std::cout << "ACTIVATION PROXY RETRY " << activation_attempts_ << "/2: " << res.error << "\n";
            try {
                const auto decoded = decode_activation_request(activation_retry_archived_);
                spawn_activation_worker(decoded, activation_retry_kind_);
            } catch (const std::exception& e) {
                std::cerr << "WARN: activation retry decode failed: " << e.what() << "\n";
            }
        } else {
            std::cerr << "ACTIVATION PROXY FAILED: kind=" << kind_str << " err=" << res.error << "\n";
        }
    }

    void handle_paired_sync(const IdsAppMessage& msg) {
        try {
            const auto ps = decode_paired_sync(msg.payload);
            std::cout << "PAIREDSYNC RX: domain=" << safe_text(ps.domain) << "\n";
            paired_sync_progress_.accept(ps);
            if (paired_sync_progress_.complete() && !paired_sync_noted_) {
                paired_sync_noted_ = true;
                execute_setup_step(note_paired_sync_observed(setup_drive_));
            }
        } catch (const std::exception& e) {
            std::cerr << "WARN: PairedSync message ignored: " << e.what() << "\n";
        }
    }

    void maybe_start_appstore(std::chrono::steady_clock::time_point now) {
        if (appstore_sync_ == nullptr || appstore_started_ || appstore_done_ || appstore_failed_) {
            return;
        }
        auto* lane = ids_.find_appstore_lane();
        if (lane == nullptr) {
            if (now - data_stage_start_ > std::chrono::seconds(90)) {
                appstore_failed_ = true;
                appstore_verdict_at_ = now;
                std::cerr << "APPSTORE SYNC: FAILED default-class-c-lane-unavailable.\n";
            }
            return;
        }
        if (lane->socket_pair_handshake_received || now - data_stage_start_ > std::chrono::seconds(60)) {
            appstore_started_ = true;
            if (auto req = appstore_sync_->start_session()) {
                appstore_lane_port_ = lane->remote_port;
                ids_.set_appstore_lane_port(appstore_lane_port_);
                (void)ids_.send_data_on_flow(
                    *lane, kAccountSyncService, req->payload, kIdsAppFlagWantsAppAck);
                appstore_sent_at_ = now;
                appstore_reply_progress_at_.reset();
                std::cout << "APPSTORE SYNC TX: kind=" << appstore_request_kind_name(req->kind) << "\n";
            }
        }
    }

    void handle_appstore_reply(IdsDataFlow& flow, const IdsAppMessage& msg) {
        try {
            const auto tr = appstore_sync_->accept_reply(msg.payload);
            const auto now = std::chrono::steady_clock::now();
            if (tr.kind == AppStoreAccountTransitionKind::send_request && tr.request) {
                appstore_lane_port_ = flow.remote_port;
                ids_.set_appstore_lane_port(appstore_lane_port_);
                (void)ids_.send_data_on_flow(
                    flow, kAccountSyncService, tr.request->payload, kIdsAppFlagWantsAppAck);
                appstore_sent_at_ = now;
                appstore_reply_progress_at_.reset();
                std::cout << "APPSTORE SYNC TX: kind=" << appstore_request_kind_name(tr.request->kind) << "\n";
            } else if (tr.kind == AppStoreAccountTransitionKind::complete) {
                appstore_done_ = true;
                appstore_verdict_at_ = now;
                std::cout << "APPSTORE SYNC: COMPLETE " << tr.summary << ".\n";
            } else if (tr.kind == AppStoreAccountTransitionKind::failed) {
                appstore_failed_ = true;
                appstore_verdict_at_ = now;
                std::cerr << "APPSTORE SYNC: FAILED " << tr.summary << ".\n";
            }
        } catch (const std::exception& e) {
            std::cerr << "WARN: AppStore reply ignored: " << e.what() << "\n";
        }
    }

    bool evaluate_stage_done() {
        const auto now = std::chrono::steady_clock::now();
        if (g_quit_requested) {
            exit_why_ = "quit";
            return true;
        }
        if (hci_.peer_disconnected()) {
            exit_why_ = "peer_disconnected";
            return true;
        }

        poll_activation_worker();
        maybe_start_nano_setup(now);
        maybe_start_appstore(now);

        if (appstore_sync_ == nullptr && nano_started_ && !nano_request_forced_ &&
            !nano_setup_.transport_complete() && snapshot_sent_at_ &&
            now - *snapshot_sent_at_ > std::chrono::seconds(25)) {
            nano_request_forced_ = true;
            try {
                execute_nano_actions(nano_setup_.on_snapshot_ack_timeout());
            } catch (const std::exception& e) {
                std::cerr << "WARN: NanoSetup snapshot timeout failed: " << e.what() << "\n";
            }
        }

        if (appstore_sync_ == nullptr && nano_committed_ && !nano_activated_ &&
            !activation_worker_.joinable() && activation_retry_archived_.empty() &&
            permit_resends_ < 2 && now - last_permit_sent_at_ >= std::chrono::seconds(12)) {
            ++permit_resends_;
            send_pbbridge_can_begin_activation();
            last_permit_sent_at_ = now;
            std::cout << "ACTIVATION PERMIT RESEND " << permit_resends_ << "/3\n";
        }

        // Dead session detector (shared between persistent and non-persistent modes).
        if (ids_.peer_reset_count() >= 12 &&
            now - ids_.last_data_event_at() > std::chrono::seconds(12)) {
            std::cout << "IDS SESSION DEAD: peer_resets=" << ids_.peer_reset_count() << "\n";
            exit_why_ = "peer_resets";
            return true;
        }

        // TX stall detector.
        if (auto* ertm = ordinary_.ordinary_transport()) {
            const std::uint64_t ack_cnt = ertm->acknowledgement_progress_count();
            if (ack_cnt != last_ack_progress_count_) {
                last_ack_progress_count_ = ack_cnt;
                last_ack_progress_at_ = now;
            }
            const std::size_t outstanding = ertm->outstanding_count();
            if (outstanding > 0) {
                const auto stall_limit = (outstanding > 1) ? std::chrono::seconds(180)
                                                           : std::chrono::seconds(600);
                if (now - last_ack_progress_at_ > stall_limit) {
                    std::cout << "IDS TX STALL: outstanding=" << outstanding << "\n";
                    if (!g_activation_confirmed && !activation_retry_archived_.empty()) {
                        std::cout << "ACTIVATION RETRY PRESERVED\n";
                    }
                    exit_why_ = "tx_stall";
                    return true;
                }
            }
        }

        if (g_persistent_mode) {
            return false;
        }

        if (appstore_sync_ != nullptr) {
            if (appstore_started_ && !appstore_done_ && !appstore_failed_ && appstore_sent_at_ &&
                app_store_reply_expired(now, *appstore_sent_at_, appstore_reply_progress_at_)) {
                appstore_failed_ = true;
                appstore_verdict_at_ = now;
                std::cerr << "APPSTORE SYNC: FAILED reply-timeout.\n";
            }
            if ((appstore_done_ || appstore_failed_) && appstore_verdict_at_ &&
                now - *appstore_verdict_at_ > std::chrono::seconds(2)) {
                exit_why_ = "stage_end";
                return true;
            }
            return false;
        }

        if (!nano_started_) {
            if (now - data_stage_start_ > std::chrono::seconds(300)) {
                exit_why_ = "stage_end";
                return true;
            }
            if ((ids_.ids_socket_pair_rx() > 0 || ids_.ids_data_started()) &&
                now - ids_.last_data_event_at() > std::chrono::seconds(120)) {
                exit_why_ = "stage_end";
                return true;
            }
        }
        if (nano_started_ && !nano_committed_ && nano_started_at_ &&
            now - *nano_started_at_ > std::chrono::seconds(180)) {
            exit_why_ = "stage_end";
            return true;
        }
        if (setup_clock_wait_ && setup_activation_at_ &&
            now - *setup_activation_at_ > std::chrono::seconds(1200)) {
            exit_why_ = "stage_end";
            return true;
        }
        if ((nano_committed_ || nano_activated_) &&
            now - nano_last_send_at_ > std::chrono::seconds(600)) {
            exit_why_ = "stage_end";
            return true;
        }
        (void)bond_epoch_;
        return false;
    }

    int compute_exit_code() const noexcept {
        if (appstore_sync_ != nullptr) {
            if (appstore_done_) {
                return 0;
            }
            if (!hci_.peer_disconnected()) {
                return 1;
            }
            return 75;
        }
        if (g_persistent_mode) {
            return g_quit_requested ? 0 : 75;
        }
        if (hci_.peer_disconnected() && !setup_drive_.setup_complete &&
            (nano_committed_ || resume_encrypted_)) {
            return 75;
        }
        return 0;
    }

    HciLinkSession& hci_;
    OrdinaryLinkEngine& ordinary_;
    IdsTransportMux& ids_;
    const HostIdentity& host_identity_;
    bool resume_encrypted_ = false;
    const AppStoreRun* appstore_run_ = nullptr;
    SetupCursor& cursor_;
    std::chrono::steady_clock::time_point bond_epoch_;

    NanoInitialSetup nano_setup_;
    SetupDrive setup_drive_;
    PairedSyncPeerProgress paired_sync_progress_;
    std::vector<EarlyNanoEvent> early_nano_events_;
    bool nano_started_ = false;
    bool nano_request_forced_ = false;
    bool nano_committed_ = false;
    bool nano_activated_ = false;
    bool is_setup_noted_ = false;
    bool paired_sync_noted_ = false;
    bool setup_clock_wait_ = false;
    int permit_resends_ = 0;

    std::chrono::steady_clock::time_point data_stage_start_{};
    std::optional<std::chrono::steady_clock::time_point> nano_eligible_at_;
    std::optional<std::chrono::steady_clock::time_point> nano_started_at_;
    std::optional<std::chrono::steady_clock::time_point> snapshot_sent_at_;
    std::chrono::steady_clock::time_point nano_last_send_at_{};
    std::chrono::steady_clock::time_point last_permit_sent_at_{};
    std::optional<std::chrono::steady_clock::time_point> setup_activation_at_;

    std::string initial_sync_request_uuid_;
    std::string activation_fetch_uuid_;
    bool activation_session_replied_ = false;
    std::vector<std::uint8_t> activation_retry_archived_;
    ActivationRequestKind activation_retry_kind_ = ActivationRequestKind::session;
    int activation_attempts_ = 0;
    ActivationWorkerState activation_state_;
    std::jthread activation_worker_;

    std::unique_ptr<AppStoreAccountSync> appstore_sync_;
    bool appstore_started_ = false;
    bool appstore_done_ = false;
    bool appstore_failed_ = false;
    std::optional<std::uint16_t> appstore_lane_port_;
    std::optional<std::chrono::steady_clock::time_point> appstore_sent_at_;
    std::optional<std::chrono::steady_clock::time_point> appstore_reply_progress_at_;
    std::optional<std::chrono::steady_clock::time_point> appstore_verdict_at_;

    std::uint64_t last_ack_progress_count_ = 0;
    std::chrono::steady_clock::time_point last_ack_progress_at_{};
    std::string exit_why_ = "stage_end";
};

// ---------------------------------------------------------------------------
// 8. Resumed Credential Loader
// ---------------------------------------------------------------------------

bool load_resumed_bundle(const BondRecord* resume_bond, const PairingRecord* resume_record,
                         PairedIdentityBundle& out_bundle) {
    if (resume_bond == nullptr || resume_record == nullptr) {
        std::cerr << "FAIL: resume requested without both BondRecord and PairingRecord.\n";
        return false;
    }
    out_bundle.local_material = LocalPairingMaterial::restore(resume_record->material);
    out_bundle.peer_class_d_keys = resume_record->peer_class_d_keys;
    out_bundle.peer_class_c_keys = resume_record->peer_class_c_keys;
    out_bundle.peer_identity = resume_record->peer_identity;
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

int run_probe(std::uint16_t adapter_index, std::array<std::uint8_t, 6> address, std::uint8_t peer_type,
              std::uint8_t own_type, const std::array<std::uint8_t, 12>* setup_binding, bool enter_pin,
              std::unique_ptr<aw::LinuxHciTransport> preopened,
              const aw::BondRecord* resume_bond,
              const aw::PairingRecord* resume_record,
              const AppStoreRun* appstore_run) {
    try {
    (void)own_type;
    g_peer_closed_the_link = false;
    g_activation_confirmed = false;

    struct CallbackResetGuard {
        ~CallbackResetGuard() {
            g_bt_cl_time_sync = {};
            g_bt_cl_service_removed = {};
            g_control_dispatch = {};
        }
    } cb_guard;

    const bool resume_encrypted = (resume_bond != nullptr);
    HciLinkSession hci(adapter_index, address, peer_type, std::move(preopened));

    std::uint8_t peer_bt_cl_version = 0;
    if (!hci.open_and_connect(resume_encrypted, resume_bond, peer_bt_cl_version)) {
        return 1;
    }

    g_bt_cl_time_sync = [&hci, peer_bt_cl_version]() { hci.send_time_sync(peer_bt_cl_version); };
    g_bt_cl_service_removed = [&hci, peer_bt_cl_version](std::span<const std::uint8_t> payload) {
        hci.answer_service_removed(peer_bt_cl_version, payload);
    };

    PairedIdentityBundle bundle;
    SetupCursor cursor;
    std::chrono::steady_clock::time_point bond_epoch = std::chrono::steady_clock::now();

    if (resume_encrypted) {
        if (!load_resumed_bundle(resume_bond, resume_record, bundle)) {
            hci.disconnect();
            return 1;
        }
    } else {
        PairingStage pairing(hci, peer_bt_cl_version, address, peer_type);
        const int rc = pairing.run(setup_binding, enter_pin, bundle, cursor, bond_epoch);
        if (rc >= 0) {
            hci.disconnect();
            return rc;
        }
    }

    OrdinaryLinkEngine ordinary(hci, peer_bt_cl_version, bundle, resume_encrypted);
    if (!ordinary.open_normal_pipe_and_prelude(cursor)) {
        hci.disconnect();
        return 1;
    }

    auto control_pump = []() {
        g_control_link.pump();
        if (g_control_dispatch) {
            g_control_dispatch();
        }
    };

    if (!ordinary.establish_class_d(cursor, control_pump)) {
        hci.disconnect();
        return 1;
    }

    IdsTransportMux ids(ordinary);

    auto await_stage = [&](std::chrono::milliseconds budget,
                           const std::function<bool()>& done_fn) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            control_pump();
            if (done_fn()) {
                return true;
            }
            if (hci.peer_disconnected()) {
                return true;
            }
            ids.retransmit_tcp();
            ordinary.pump_ordinary();

            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (rem <= std::chrono::milliseconds::zero()) {
                break;
            }
            auto pkt = hci.receive_slice(std::min(rem, std::chrono::milliseconds(500)));
            if (!pkt) {
                continue;
            }
            if (!pkt->empty() && (*pkt)[0] == 0x04) {
                hci.observe_hci_event(*pkt);
                continue;
            }
            const auto accepted = hci.link().accept(*pkt);
            if (accepted.event) {
                hci.observe_hci_event(*accepted.event);
            }
            if (!accepted.pdu) {
                continue;
            }
            const auto& l2 = *accepted.pdu;
            if (l2.cid == 0x0004) {
                hci.send_att_reply(l2.payload);
            } else if (l2.cid == kCompanionLinkSignalingCid) {
                try {
                    const auto cl = decode_companionlink_pdu(peer_bt_cl_version, l2.payload);
                    if (cl.opcode == kBtClTimeSyncRequestOpcode && g_bt_cl_time_sync) {
                        g_bt_cl_time_sync();
                    } else if (cl.opcode == kCompanionLinkServiceRemovedOpcode && g_bt_cl_service_removed) {
                        g_bt_cl_service_removed(cl.payload);
                    } else {
                        hci.handle_normal_signaling(peer_bt_cl_version, cl);
                    }
                } catch (const std::exception& e) {
                    std::cerr << "WARN: BT_CL signaling ignored: " << e.what() << "\n";
                }
            } else if (l2.cid == kCompanionLinkTerminusLinkCid) {
                ordinary.accept_ordinary_ertm(
                    l2.payload,
                    [&ordinary](std::span<const std::uint8_t> ike) { ordinary.route_ike_packet(ike); },
                    [&ids](std::span<const std::uint8_t> clear_ip, bool is_class_c) {
                        ids.handle_clear_ip(clear_ip, is_class_c);
                    });
            } else {
                log_unhandled_cid(l2.cid, l2.payload);
            }
        }
        return done_fn();
    };

    SessionOrchestrator orchestrator(
        hci, ordinary, ids, hci.host_identity(), resume_encrypted, appstore_run, cursor, bond_epoch);
    orchestrator.arm_control_link();

    struct LinkDownGuard {
        OrdinaryLinkEngine& ordinary;
        HciLinkSession& hci;
        std::string& exit_why;
        ~LinkDownGuard() {
            if (ordinary.link_ready()) {
                const std::string why = hci.peer_disconnected()
                                            ? std::string("peer_disconnected")
                                            : (g_quit_requested ? std::string("quit") : exit_why);
                g_control_link.emit("ev=link_down pass=" + std::to_string(g_current_pass) +
                                    " why=" + why);
            }
            g_control_dispatch = {};
        }
    } link_down_guard{ordinary, hci, orchestrator.exit_why()};

    if (!ordinary.bootstrap_post_connect_and_link_director(cursor, await_stage)) {
        hci.disconnect();
        return hci.peer_disconnected() ? 75 : 1;
    }

    const int exit_code = orchestrator.run(await_stage);

    hci.disconnect();
    return exit_code;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: unhandled probe error: " << e.what() << "\n";
        return 1;
    }
}

}  // namespace aw::cli
