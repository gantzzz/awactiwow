#include "cli/linux_hci_helpers.hpp"

#include "aw/advertisement.hpp"
#include "aw/bond_record.hpp"
#include "aw/bond_store.hpp"
#include "aw/hci.hpp"
#include "aw/pairing_record.hpp"
#include "aw/smp_crypto.hpp"
#include "cli/cli_utils.hpp"
#include "cli/control_link.hpp"
#include "cli/session_probe.hpp"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace aw::cli {

bool g_persistent_mode = false;
bool g_quit_requested = false;
int g_current_pass = 0;

std::function<void()> g_control_dispatch;
std::function<void()> g_bt_cl_time_sync;
std::function<void(std::span<const std::uint8_t>)> g_bt_cl_service_removed;

bool g_peer_closed_the_link = false;
bool g_activation_confirmed = false;

namespace {

volatile std::sig_atomic_t g_pin_cancelled = 0;

void pin_sigint_handler(int /*signum*/) noexcept {
    g_pin_cancelled = 1;
}

[[nodiscard]] std::uint16_t read_u16_le(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(data[offset]) |
        (static_cast<std::uint16_t>(data[offset + 1]) << 8U));
}

[[nodiscard]] std::vector<std::uint8_t> att_error(std::uint8_t opcode, std::uint16_t handle) {
    return {
        0x01,
        opcode,
        static_cast<std::uint8_t>(handle & 0xFFU),
        static_cast<std::uint8_t>((handle >> 8U) & 0xFFU),
        0x0A,
    };
}

[[nodiscard]] std::vector<std::uint8_t> att_ascii_bytes(std::initializer_list<std::uint8_t> prefix,
                                                        std::string_view text) {
    std::vector<std::uint8_t> out;
    out.reserve(prefix.size() + text.size());
    out.insert(out.end(), prefix.begin(), prefix.end());
    for (char ch : text) {
        out.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(ch)));
    }
    return out;
}

[[nodiscard]] std::string to_lower_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

[[nodiscard]] std::string env_or_default(const char* env_name, const char* fallback) {
    if (const char* val = std::getenv(env_name); val != nullptr && val[0] != '\0') {
        return val;
    }
    return fallback;
}

class ScopedFd {
public:
    explicit ScopedFd(int fd = -1) noexcept : fd_(fd) {}
    ~ScopedFd() { reset(); }

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] explicit operator bool() const noexcept { return fd_ >= 0; }

    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = new_fd;
    }

private:
    int fd_ = -1;
};

[[nodiscard]] bool read_exact_file(const std::string& path, std::span<std::uint8_t> out) noexcept {
    ScopedFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd) {
        return false;
    }

    std::size_t total = 0;
    while (total < out.size()) {
        const ssize_t n = ::read(fd.get(), out.data() + total, out.size() - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        total += static_cast<std::size_t>(n);
    }

    std::uint8_t trailing = 0;
    for (;;) {
        const ssize_t extra = ::read(fd.get(), &trailing, 1);
        if (extra < 0 && errno == EINTR) {
            continue;
        }
        return extra == 0;
    }
}

[[nodiscard]] bool write_private_file(const std::string& path, std::span<const std::uint8_t> data) noexcept {
    ScopedFd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    if (!fd) {
        return false;
    }

    std::size_t written = 0;
    while (written < data.size()) {
        const ssize_t n = ::write(fd.get(), data.data() + written, data.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        written += static_cast<std::size_t>(n);
    }
    return true;
}

void fill_csprng(std::span<std::uint8_t> out) {
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        OPENSSL_cleanse(out.data(), out.size());
        throw std::runtime_error("OS CSPRNG failure");
    }
}

[[nodiscard]] std::optional<AppStoreRun> load_appstore_run(const std::string& path,
                                                           aw::AppStoreAccountMode mode) {
    constexpr std::size_t kMaxAccountFileBytes = 65536;
    ScopedFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd) {
        return std::nullopt;
    }

    std::string buffer;
    std::array<char, 1024> chunk{};
    for (;;) {
        const ssize_t n = ::read(fd.get(), chunk.data(), chunk.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            OPENSSL_cleanse(chunk.data(), chunk.size());
            if (!buffer.empty()) {
                OPENSSL_cleanse(buffer.data(), buffer.size());
            }
            return std::nullopt;
        }
        if (n == 0) {
            break;
        }
        if (buffer.size() + static_cast<std::size_t>(n) > kMaxAccountFileBytes) {
            OPENSSL_cleanse(chunk.data(), chunk.size());
            OPENSSL_cleanse(buffer.data(), buffer.size());
            return std::nullopt;
        }
        buffer.append(chunk.data(), static_cast<std::size_t>(n));
    }
    OPENSSL_cleanse(chunk.data(), chunk.size());

    auto username = aw::parse_app_store_username_config(buffer);
    if (!buffer.empty()) {
        OPENSSL_cleanse(buffer.data(), buffer.size());
    }
    if (!username || username->empty()) {
        return std::nullopt;
    }

    AppStoreRun run;
    run.mode = mode;
    run.username = std::move(*username);
    return run;
}

[[nodiscard]] bool power_off_bluez_adapter(std::uint16_t adapter_index) {
    const std::string object_path = "/org/bluez/hci" + std::to_string(adapter_index);
    const pid_t pid = ::fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        std::string arg0 = "busctl";
        std::string arg1 = "--system";
        std::string arg2 = "set-property";
        std::string arg3 = "org.bluez";
        std::string arg4 = object_path;
        std::string arg5 = "org.bluez.Adapter1";
        std::string arg6 = "Powered";
        std::string arg7 = "b";
        std::string arg8 = "false";
        char* const argv[] = {
            arg0.data(), arg1.data(), arg2.data(), arg3.data(), arg4.data(),
            arg5.data(), arg6.data(), arg7.data(), arg8.data(), nullptr,
        };
        ::execvp("busctl", argv);
        ::_exit(127);
    }

    int status = 0;
    for (;;) {
        const pid_t waited = ::waitpid(pid, &status, 0);
        if (waited < 0 && errno == EINTR) {
            continue;
        }
        if (waited != pid) {
            return false;
        }
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
}

class BluezPowerOffGuard {
public:
    explicit BluezPowerOffGuard(std::uint16_t adapter_index) noexcept : adapter_index_(adapter_index) {}
    ~BluezPowerOffGuard() {
        std::cout << "Adapter hci" << adapter_index_
                  << " stays powered off; restart bluetooth.service before the next run.\n";
    }

    BluezPowerOffGuard(const BluezPowerOffGuard&) = delete;
    BluezPowerOffGuard& operator=(const BluezPowerOffGuard&) = delete;

private:
    std::uint16_t adapter_index_;
};

class LeScanDisableGuard {
public:
    explicit LeScanDisableGuard(aw::LinuxHciTransport& transport) noexcept : transport_(transport) {}
    ~LeScanDisableGuard() {
        try {
            transport_.send(aw::hci_le_set_scan_enable(false, false));
        } catch (...) {
        }
    }

    LeScanDisableGuard(const LeScanDisableGuard&) = delete;
    LeScanDisableGuard& operator=(const LeScanDisableGuard&) = delete;

private:
    aw::LinuxHciTransport& transport_;
};

[[nodiscard]] std::unique_ptr<aw::LinuxHciTransport> open_channel_retry(std::uint16_t adapter_index,
                                                                        int max_attempts) {
    for (int attempt = 1; attempt <= max_attempts; ++attempt) {
        (void)power_off_bluez_adapter(adapter_index);
        try {
            return aw::LinuxHciTransport::open_user_channel(adapter_index);
        } catch (const std::exception& ex) {
            std::cerr << "HCI user-channel attempt " << attempt << " failed: "
                      << safe_text(ex.what()) << ".\n";
            if (attempt < max_attempts) {
                std::this_thread::sleep_for(std::chrono::seconds(3));
            }
        }
    }
    std::cerr << "Could not bind the HCI user channel; restart bluetooth.service and retry.\n";
    return nullptr;
}

bool reset_controller_best_effort(aw::LinuxHciTransport& transport) {
    static constexpr std::array<std::uint8_t, 4> kHciReset{0x01, 0x03, 0x0C, 0x00};

    for (int attempt = 1; attempt <= 3; ++attempt) {
        try {
            transport.send(kHciReset);
        } catch (const std::exception& ex) {
            std::cerr << "Reset send failed (attempt " << attempt << "/3): "
                      << safe_text(ex.what()) << ".\n";
            if (attempt < 3) {
                std::this_thread::sleep_for(std::chrono::milliseconds(700));
                continue;
            }
            return false;
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        bool timed_out = false;
        while (!timed_out) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                timed_out = true;
                break;
            }
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            auto packet = transport.receive(remaining);
            if (!packet) {
                timed_out = true;
                break;
            }
            std::optional<aw::HciCommandComplete> cc;
            try {
                cc = aw::parse_hci_command_complete(*packet);
            } catch (const std::exception&) {
                continue;
            }
            if (!cc || cc->opcode != 0x0C03) {
                continue;
            }
            if (!cc->return_parameters.empty() && cc->return_parameters[0] == 0x00) {
                return true;
            }
            std::cerr << "Reset reported a controller error.\n";
            return false;
        }

        if (attempt < 3) {
            std::cerr << "Reset was not acknowledged (attempt " << attempt << "/3); retrying.\n";
            std::this_thread::sleep_for(std::chrono::milliseconds(700));
        } else {
            std::cerr << "Reset was not acknowledged (attempt 3/3); continuing with the controller as it is.\n";
        }
    }
    return false;
}

[[nodiscard]] std::optional<HciSetupBeacon> hci_scan_setup_beacon(aw::LinuxHciTransport& transport,
                                                                  std::chrono::milliseconds budget) {
    transport.send(aw::hci_le_set_scan_parameters(true, 0x00));
    transport.send(aw::hci_le_set_scan_enable(true, true));
    LeScanDisableGuard stop_scan(transport);

    const auto deadline = std::chrono::steady_clock::now() + budget;
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return std::nullopt;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        const auto slice = std::min(remaining, std::chrono::milliseconds(500));
        auto packet = transport.receive(slice);
        if (!packet || packet->empty() || (*packet)[0] != 0x04) {
            continue;
        }

        std::optional<aw::HciCommandComplete> cc;
        try {
            cc = aw::parse_hci_command_complete(*packet);
        } catch (const std::exception&) {
            cc.reset();
        }
        if (cc && (cc->opcode == 0x200B || cc->opcode == 0x200C)) {
            if (cc->return_parameters.empty() || cc->return_parameters[0] != 0x00) {
                throw std::runtime_error("LE scan command was refused by the controller");
            }
            continue;
        }

        std::optional<aw::LeAdvertisingReport> report;
        try {
            report = aw::parse_le_advertising_report(*packet);
        } catch (const std::exception&) {
            continue;
        }
        if (!report) {
            continue;
        }

        std::size_t pos = 0;
        while (pos < report->data.size()) {
            const std::uint8_t ad_len = report->data[pos];
            if (ad_len == 0 || pos + 1 + ad_len > report->data.size()) {
                break;
            }
            const std::uint8_t ad_type = report->data[pos + 1];
            if (ad_type == 0x16 && ad_len >= 3) {
                const std::uint16_t uuid = static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(report->data[pos + 2]) |
                    (static_cast<std::uint16_t>(report->data[pos + 3]) << 8U));
                if (uuid == 0xFE25) {
                    const auto service_data = std::span<const std::uint8_t>(report->data)
                                                  .subspan(pos + 4, static_cast<std::size_t>(ad_len - 3));
                    if (aw::parse_setup_advertisement(service_data).has_value()) {
                        HciSetupBeacon beacon;
                        beacon.address = report->address;
                        beacon.address_type = report->address_type;
                        beacon.rssi = static_cast<int>(report->rssi);
                        beacon.service_data.assign(service_data.begin(), service_data.end());
                        return beacon;
                    }
                }
            }
            pos += 1U + ad_len;
        }
    }
}

[[nodiscard]] bool extract_setup_binding(std::span<const std::uint8_t> service_data,
                                         std::array<std::uint8_t, 12>& out_binding) noexcept {
    if (service_data.empty()) {
        return false;
    }

    std::span<const std::uint8_t> payload;
    if ((service_data[0] & 0x80U) != 0U) {
        if (service_data.size() < 2U) {
            return false;
        }
        const std::size_t len = static_cast<std::size_t>(service_data[1] & 0x1FU);
        if (service_data.size() < 2U + len) {
            return false;
        }
        payload = service_data.subspan(2U, len);
    } else {
        payload = service_data.subspan(1U);
    }

    if (payload.size() < out_binding.size()) {
        return false;
    }
    std::copy_n(payload.begin(), out_binding.size(), out_binding.begin());
    return true;
}

struct ResolvedPeer {
    std::array<std::uint8_t, 6> address{};
    std::uint8_t address_type = 0;
};

[[nodiscard]] bool pump_idle_control(bool persistent, int pass) {
    g_control_link.pump();
    for (const auto& cmd : g_control_link.take_commands()) {
        if (cmd.name == "quit") {
            g_quit_requested = true;
            g_control_link.emit("ev=quit_ack");
            return true;
        }
        if (cmd.name == "ping") {
            g_control_link.emit("ev=pong");
        } else if (cmd.name == "status") {
            g_control_link.emit("ev=status persistent=" + std::string(persistent ? "1" : "0") +
                                " pass=" + std::to_string(pass) +
                                " link_ready=0 urgent_c_ready=0 urgent_d_ready=0 blt_mapped=0 "
                                "ids_data_active=0 peer_disconnected=1");
        }
    }
    return g_quit_requested;
}

[[nodiscard]] std::optional<ResolvedPeer> hci_resolve_bonded_peer(aw::LinuxHciTransport& transport,
                                                                  const aw::BondRecord& bond,
                                                                  std::chrono::milliseconds budget,
                                                                  bool persistent,
                                                                  int pass) {
    transport.send(aw::hci_le_set_scan_parameters(true, 0x00));
    transport.send(aw::hci_le_set_scan_enable(true, true));
    LeScanDisableGuard stop_scan(transport);

    const auto deadline = std::chrono::steady_clock::now() + budget;
    for (;;) {
        if (pump_idle_control(persistent, pass)) {
            return std::nullopt;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return std::nullopt;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        const auto slice = std::min(remaining, std::chrono::milliseconds(500));
        auto packet = transport.receive(slice);
        if (!packet || packet->empty() || (*packet)[0] != 0x04) {
            continue;
        }

        std::optional<aw::HciCommandComplete> cc;
        try {
            cc = aw::parse_hci_command_complete(*packet);
        } catch (const std::exception&) {
            cc.reset();
        }
        if (cc && (cc->opcode == 0x200B || cc->opcode == 0x200C)) {
            if (cc->return_parameters.empty() || cc->return_parameters[0] != 0x00) {
                throw std::runtime_error("LE scan command was refused by the controller");
            }
            continue;
        }

        std::optional<aw::LeAdvertisingReport> report;
        try {
            report = aw::parse_le_advertising_report(*packet);
        } catch (const std::exception&) {
            continue;
        }
        if (!report) {
            continue;
        }

        bool matched = (report->address == bond.peer_connection_address);
        if (!matched && report->address_type == 0x01 && (report->address[5] & 0xC0U) == 0x40U) {
            const std::array<std::uint8_t, 3> prand{
                report->address[3], report->address[4], report->address[5]};
            const std::array<std::uint8_t, 3> expected_hash{
                report->address[0], report->address[1], report->address[2]};
            if (aw::smp_crypto::ah(bond.peer_identity_resolving_key, prand) == expected_hash) {
                matched = true;
            }
        }
        if (matched) {
            return ResolvedPeer{report->address, report->address_type};
        }
    }
}

struct ParsedEndpointArgs {
    std::array<std::uint8_t, 6> address{};
    std::uint8_t peer_type = 0x01;
    std::uint16_t adapter_index = 0;
};

[[nodiscard]] std::optional<ParsedEndpointArgs> parse_endpoint_args(int argc, char** argv) {
    if (argc != 4 && argc != 6) {
        return std::nullopt;
    }
    const auto address = parse_wire_address(argv[2]);
    if (!address) {
        return std::nullopt;
    }

    ParsedEndpointArgs parsed;
    parsed.address = *address;

    const std::string_view type_arg(argv[3]);
    if (type_arg == "public") {
        parsed.peer_type = 0x00;
    } else if (type_arg == "random") {
        parsed.peer_type = 0x01;
    } else {
        return std::nullopt;
    }

    if (argc == 6) {
        if (std::string_view(argv[4]) != "--adapter") {
            return std::nullopt;
        }
        const auto adapter = parse_int(argv[5], 0, 15);
        if (!adapter) {
            return std::nullopt;
        }
        parsed.adapter_index = static_cast<std::uint16_t>(*adapter);
    }

    return parsed;
}

[[nodiscard]] bool wait_hci_reset_ok(aw::LinuxHciTransport& transport) {
    static constexpr std::array<std::uint8_t, 4> kHciReset{0x01, 0x03, 0x0C, 0x00};
    transport.send(kHciReset);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        auto packet = transport.receive(remaining);
        if (!packet) {
            return false;
        }
        std::optional<aw::HciCommandComplete> cc;
        try {
            cc = aw::parse_hci_command_complete(*packet);
        } catch (const std::exception&) {
            continue;
        }
        if (cc && cc->opcode == 0x0C03) {
            return !cc->return_parameters.empty() && cc->return_parameters[0] == 0x00;
        }
    }
}

[[nodiscard]] std::optional<aw::LeConnectionComplete> wait_le_connection(aw::LinuxHciTransport& transport) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return std::nullopt;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        auto packet = transport.receive(remaining);
        if (!packet) {
            return std::nullopt;
        }

        if (auto cs = aw::parse_hci_command_status(*packet); cs && cs->opcode == 0x200D) {
            if (cs->status != 0x00) {
                return std::nullopt;
            }
            continue;
        }
        if (auto cc = aw::parse_hci_command_complete(*packet); cc && cc->opcode == 0x200D) {
            if (cc->return_parameters.empty() || cc->return_parameters[0] != 0x00) {
                return std::nullopt;
            }
            continue;
        }
        if (auto conn = aw::parse_le_connection_complete(*packet); conn) {
            return conn;
        }
    }
}

enum class DisconnectWaitResult {
    completed,
    timed_out,
    failed,
};

[[nodiscard]] DisconnectWaitResult wait_disconnection_complete(aw::LinuxHciTransport& transport,
                                                             std::uint16_t handle) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return DisconnectWaitResult::timed_out;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        auto packet = transport.receive(remaining);
        if (!packet) {
            return DisconnectWaitResult::timed_out;
        }

        if (auto cs = aw::parse_hci_command_status(*packet); cs && cs->opcode == 0x0406) {
            if (cs->status != 0x00) {
                return DisconnectWaitResult::failed;
            }
            continue;
        }
        if (auto cc = aw::parse_hci_command_complete(*packet); cc && cc->opcode == 0x0406) {
            if (cc->return_parameters.empty() || cc->return_parameters[0] != 0x00) {
                return DisconnectWaitResult::failed;
            }
            continue;
        }
        if (auto disc = aw::parse_disconnection_complete(*packet); disc && disc->handle == handle) {
            return (disc->status == 0x00) ? DisconnectWaitResult::completed : DisconnectWaitResult::failed;
        }
    }
}

}  // namespace

bool spi_nonzero(const std::array<std::uint8_t, 4>& spi) {
    return std::any_of(spi.begin(), spi.end(), [](std::uint8_t b) { return b != 0x00; });
}

bool ascii_case_equals(std::string_view left, std::string_view right) {
    if (left.size() != right.size()) {
        return false;
    }
    const auto fold = [](char ch) noexcept -> unsigned char {
        const auto uc = static_cast<unsigned char>(ch);
        if (uc >= 'A' && uc <= 'Z') {
            return static_cast<unsigned char>(uc + 32U);
        }
        return uc;
    };
    for (std::size_t i = 0; i < left.size(); ++i) {
        if (fold(left[i]) != fold(right[i])) {
            return false;
        }
    }
    return true;
}

void log_unhandled_cid(std::uint16_t cid, std::span<const std::uint8_t> payload) {
    static std::mutex cid_mutex;
    static std::unordered_map<std::uint16_t, std::size_t> cid_counts;

    std::size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(cid_mutex);
        count = ++cid_counts[cid];
    }

    if (count <= 3 || count % 500 == 0) {
        const std::size_t head_len = std::min<std::size_t>(payload.size(), 8);
        const std::string head_hex = to_lower_hex(payload.subspan(0, head_len));
        std::fprintf(stderr,
                     "Unhandled L2CAP CID 0x%04x (count=%zu, size=%zu, head=%s)\n",
                     static_cast<unsigned int>(cid),
                     count,
                     payload.size(),
                     head_hex.c_str());
    }

    if (g_control_link.ready()) {
        g_control_link.emit("ev=unknown_cid cid=" + std::to_string(cid) +
                            " size=" + std::to_string(payload.size()) +
                            " hex=" + to_lower_hex(payload));
    }
}

std::vector<std::uint8_t> att_reply(std::span<const std::uint8_t> request) {
    if (request.empty()) {
        return {};
    }

    const std::uint8_t opcode = request[0];
    switch (opcode) {
        case 0x02: {  // Exchange MTU Request
            if (request.size() < 3) {
                return {};
            }
            const std::uint16_t client_mtu = read_u16_le(request, 1);
            const std::uint16_t server_mtu = std::clamp<std::uint16_t>(client_mtu, 23, 251);
            return {
                0x03,
                static_cast<std::uint8_t>(server_mtu & 0xFFU),
                static_cast<std::uint8_t>((server_mtu >> 8U) & 0xFFU),
            };
        }

        case 0x10: {  // Read By Group Type Request
            if (request.size() < 5) {
                return {};
            }
            const std::uint16_t start = read_u16_le(request, 1);
            const std::uint16_t end = read_u16_le(request, 3);
            const std::uint16_t uuid = (request.size() >= 7) ? read_u16_le(request, 5) : 0x2800;
            if (uuid != 0x2800) {
                return att_error(opcode, start);
            }
            if (start <= 1 && end >= 1) {
                return {0x11, 0x06,
                        0x01, 0x00, 0x05, 0x00, 0x00, 0x18,
                        0x06, 0x00, 0x09, 0x00, 0x01, 0x18,
                        0x0A, 0x00, 0x10, 0x00, 0x0A, 0x18};
            }
            if (start <= 6 && end >= 6) {
                return {0x11, 0x06,
                        0x06, 0x00, 0x09, 0x00, 0x01, 0x18,
                        0x0A, 0x00, 0x10, 0x00, 0x0A, 0x18,
                        0x11, 0x00, 0x14, 0x00, 0x25, 0xFE};
            }
            if (start <= 10 && end >= 10) {
                return {0x11, 0x06,
                        0x0A, 0x00, 0x10, 0x00, 0x0A, 0x18,
                        0x11, 0x00, 0x14, 0x00, 0x25, 0xFE};
            }
            if (start <= 17 && end >= 17) {
                return {0x11, 0x06, 0x11, 0x00, 0x14, 0x00, 0x25, 0xFE};
            }
            return att_error(opcode, start);
        }

        case 0x08: {  // Read By Type Request
            if (request.size() < 5) {
                return {};
            }
            const std::uint16_t start = read_u16_le(request, 1);
            const std::uint16_t end = read_u16_le(request, 3);
            const std::uint16_t uuid = (request.size() >= 7) ? read_u16_le(request, 5) : 0;

            if (uuid == 0x2803) {
                if (start <= 2 && end >= 5) {
                    return {0x09, 0x07,
                            0x02, 0x00, 0x02, 0x03, 0x00, 0x00, 0x2A,
                            0x04, 0x00, 0x02, 0x05, 0x00, 0x01, 0x2A};
                }
                if (start <= 7 && end >= 8) {
                    return {0x09, 0x07, 0x07, 0x00, 0x20, 0x08, 0x00, 0x05, 0x2A};
                }
                if (start <= 11 && end >= 16) {
                    return {0x09, 0x07,
                            0x0B, 0x00, 0x02, 0x0C, 0x00, 0x29, 0x2A,
                            0x0D, 0x00, 0x02, 0x0E, 0x00, 0x24, 0x2A,
                            0x0F, 0x00, 0x02, 0x10, 0x00, 0x26, 0x2A};
                }
                if (start <= 18 && end >= 20) {
                    return {0x09, 0x07, 0x12, 0x00, 0x12, 0x13, 0x00, 0x25, 0xFE};
                }
                return att_error(opcode, start);
            }

            if (uuid == 0x2A00 && start <= 3 && end >= 3) {
                return att_ascii_bytes({0x09, 0x08, 0x03, 0x00}, "iPhone");
            }
            if (uuid == 0x2A01 && start <= 5 && end >= 5) {
                return {0x09, 0x04, 0x05, 0x00, 0x40, 0x00};
            }
            if (uuid == 0x2A29 && start <= 12 && end >= 12) {
                return att_ascii_bytes({0x09, 0x0C, 0x0C, 0x00}, "Apple Inc.");
            }
            if (uuid == 0x2A24 && start <= 14 && end >= 14) {
                return att_ascii_bytes({0x09, 0x0C, 0x0E, 0x00}, "iPhone16,2");
            }
            if (uuid == 0x2A26 && start <= 16 && end >= 16) {
                return att_ascii_bytes({0x09, 0x06, 0x10, 0x00}, "21.6");
            }
            if (uuid == 0xFE25 && start <= 19 && end >= 19) {
                return {0x09, 0x07, 0x13, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00};
            }
            return att_error(opcode, start);
        }

        case 0x0A: {  // Read Request
            if (request.size() < 3) {
                return {};
            }
            const std::uint16_t handle = read_u16_le(request, 1);
            switch (handle) {
                case 3:
                    return att_ascii_bytes({0x0B}, "iPhone");
                case 5:
                    return {0x0B, 0x40, 0x00};
                case 12:
                    return att_ascii_bytes({0x0B}, "Apple Inc.");
                case 14:
                    return att_ascii_bytes({0x0B}, "iPhone16,2");
                case 16:
                    return att_ascii_bytes({0x0B}, "21.6");
                case 19:
                    return {0x0B, 0x20, 0x00, 0x00, 0x00, 0x00};
                default:
                    return att_error(opcode, handle);
            }
        }

        case 0x04: {  // Find Information Request
            if (request.size() < 5) {
                return {};
            }
            const std::uint16_t start = read_u16_le(request, 1);
            const std::uint16_t end = read_u16_le(request, 3);
            if (start <= 9 && end >= 9) {
                return {0x05, 0x01, 0x09, 0x00, 0x02, 0x29};
            }
            if (start <= 20 && end >= 20) {
                return {0x05, 0x01, 0x14, 0x00, 0x02, 0x29};
            }
            return att_error(opcode, start);
        }

        case 0x12: {  // Write Request
            if (request.size() < 3) {
                return {};
            }
            return {0x13};
        }

        case 0x52:  // Write Command
        case 0x1B:  // Handle Value Notification
            return {};

        case 0x1D:  // Handle Value Indication
            return {0x1E};

        default:
            return {};
    }
}

LocalPinEntry::LocalPinEntry() {
    fd_ = ::open("/dev/tty", O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd_ < 0 || ::isatty(fd_) != 1) {
        fail_closed();
    }

    if (::tcgetattr(fd_, &saved_) != 0) {
        fail_closed();
    }

    termios no_echo = saved_;
    no_echo.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    if (::tcsetattr(fd_, TCSANOW, &no_echo) != 0) {
        fail_closed();
    }
    armed_ = true;

    g_pin_cancelled = 0;
    struct sigaction sa {};
    sa.sa_handler = pin_sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (::sigaction(SIGINT, &sa, &previous_int_) != 0) {
        restore_terminal();
        throw std::runtime_error("Could not arm PIN cancellation");
    }
    signal_armed_ = true;
}

LocalPinEntry::~LocalPinEntry() {
    wipe();
    restore_terminal();
    if (signal_armed_) {
        ::sigaction(SIGINT, &previous_int_, nullptr);
        signal_armed_ = false;
    }
}

void LocalPinEntry::fail_closed() {
    restore_terminal();
    throw std::runtime_error("The code must be typed on a local terminal");
}

void LocalPinEntry::restore_terminal() noexcept {
    if (armed_ && fd_ >= 0) {
        ::tcsetattr(fd_, TCSANOW, &saved_);
        armed_ = false;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool LocalPinEntry::cancelled() const noexcept {
    return g_pin_cancelled != 0;
}

bool LocalPinEntry::poll() {
    if (fd_ < 0 || ready_) {
        return ready_;
    }

    for (;;) {
        char ch = 0;
        const ssize_t n = ::read(fd_, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                if (cancelled()) {
                    return false;
                }
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return false;
            }
            throw std::runtime_error("Local terminal read failed");
        }
        if (n == 0) {
            return false;
        }
        if (ch == '\n' || ch == '\r') {
            ready_ = (count_ == 6 && !overflow_);
            if (!ready_) {
                wipe();
                rejected_ = true;
            }
            overflow_ = false;
            return ready_;
        }
        if (!overflow_ && ch >= '0' && ch <= '9' && count_ < 6) {
            digits_[count_++] = ch;
        } else {
            overflow_ = true;
        }
    }
}

bool LocalPinEntry::take_rejection() noexcept {
    const bool was_rejected = rejected_;
    rejected_ = false;
    return was_rejected;
}

std::span<const std::uint8_t> LocalPinEntry::digits() const {
    if (!ready_) {
        return {};
    }
    return {reinterpret_cast<const std::uint8_t*>(digits_.data()), digits_.size()};
}

void LocalPinEntry::wipe() noexcept {
    OPENSSL_cleanse(digits_.data(), digits_.size());
    count_ = 0;
    ready_ = false;
    overflow_ = false;
}

HostIdentity load_or_create_host_identity() {
    const std::string path = env_or_default("AW_IDENTITY_FILE", ".awactiwow-identity");
    std::array<std::uint8_t, 22> raw{};

    HostIdentity identity;
    if (read_exact_file(path, raw)) {
        std::copy_n(raw.begin(), identity.address.size(), identity.address.begin());
        std::copy_n(raw.begin() + static_cast<std::ptrdiff_t>(identity.address.size()),
                    identity.irk.size(),
                    identity.irk.begin());
        OPENSSL_cleanse(raw.data(), raw.size());
        return identity;
    }

    OPENSSL_cleanse(raw.data(), raw.size());
    fill_csprng(identity.irk);
    fill_csprng(identity.address);
    identity.address[5] |= 0xC0U;

    std::copy(identity.address.begin(), identity.address.end(), raw.begin());
    std::copy(identity.irk.begin(),
              identity.irk.end(),
              raw.begin() + static_cast<std::ptrdiff_t>(identity.address.size()));

    if (!write_private_file(path, raw)) {
        std::cerr << "Warning: could not persist host BLE identity to " << path
                  << "; using session-only identity.\n";
    }
    OPENSSL_cleanse(raw.data(), raw.size());
    return identity;
}

std::array<std::uint8_t, 16> load_or_create_ids_device_uuid() {
    const std::string path = env_or_default("AW_IDS_DEVICE_FILE", ".awactiwow-ids-device");
    std::array<std::uint8_t, 16> uuid{};
    if (read_exact_file(path, uuid)) {
        return uuid;
    }

    fill_csprng(uuid);
    uuid[6] = static_cast<std::uint8_t>((uuid[6] & 0x0FU) | 0x40U);
    uuid[8] = static_cast<std::uint8_t>((uuid[8] & 0x3FU) | 0x80U);

    if (!write_private_file(path, uuid)) {
        std::cerr << "Warning: could not persist IDS device UUID to " << path
                  << "; using session-only UUID.\n";
    }
    return uuid;
}

const char* appstore_request_kind_name(aw::AppStoreAccountRequestKind kind) {
    switch (kind) {
        case aw::AppStoreAccountRequestKind::inventory:
            return "inventory";
        case aw::AppStoreAccountRequestKind::add_idms:
            return "add-idms";
        case aw::AppStoreAccountRequestKind::add_itunes_store:
            return "add-itunes-store";
    }
    return "unknown";
}

int leconnect_command(int argc, char** argv) {
    const auto parsed = parse_endpoint_args(argc, argv);
    if (!parsed) {
        print_usage(std::cerr);
        return 2;
    }

    try {
        auto transport = aw::LinuxHciTransport::open_user_channel(parsed->adapter_index);
        if (!wait_hci_reset_ok(*transport)) {
            std::cerr << "HCI reset failed or timed out.\n";
            return 1;
        }

        transport->send(aw::hci_le_create_connection(parsed->address, parsed->peer_type, 0x00));
        const auto conn = wait_le_connection(*transport);
        if (!conn) {
            std::cerr << "LE connection timed out or failed.\n";
            return 1;
        }

        std::cout << "LE connection established: handle 0x" << std::hex << conn->handle << std::dec
                  << (conn->enhanced ? " (enhanced)" : "") << "\n";

        std::this_thread::sleep_for(std::chrono::seconds(2));
        transport->send(aw::hci_disconnect(conn->handle));
        switch (wait_disconnection_complete(*transport, conn->handle)) {
            case DisconnectWaitResult::completed:
                return 0;
            case DisconnectWaitResult::timed_out:
                std::cerr << "LE disconnection complete event not observed within 5s.\n";
                return 0;
            case DisconnectWaitResult::failed:
                std::cerr << "LE disconnection failed.\n";
                return 1;
        }
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "leconnect failed: " << safe_text(ex.what()) << "\n";
        return 1;
    }
}

int btcl_command(int argc, char** argv) {
    const auto parsed = parse_endpoint_args(argc, argv);
    if (!parsed) {
        print_usage(std::cerr);
        return 2;
    }

    return run_probe(parsed->adapter_index,
                     parsed->address,
                     parsed->peer_type,
                     0x00,
                     nullptr,
                     false);
}

int control_command(int argc, char** argv) {
    std::optional<int> adapter_index;
    bool enter_pin = false;
    bool resume = false;
    bool persistent = false;
    bool appstore = false;
    bool appstore_add = false;
    std::string appstore_file;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--adapter") {
            if (i + 1 >= argc) {
                print_usage(std::cerr);
                return 2;
            }
            adapter_index = parse_int(argv[++i], 0, 15);
            if (!adapter_index) {
                print_usage(std::cerr);
                return 2;
            }
        } else if (arg == "--enter-pin") {
            enter_pin = true;
        } else if (arg == "--resume") {
            resume = true;
        } else if (arg == "--persistent") {
            persistent = true;
        } else if (arg == "--appstore") {
            appstore = true;
        } else if (arg == "--appstore-add") {
            appstore_add = true;
        } else if (arg == "--appstore-file") {
            if (i + 1 >= argc) {
                print_usage(std::cerr);
                return 2;
            }
            appstore_file = argv[++i];
            if (appstore_file.empty()) {
                print_usage(std::cerr);
                return 2;
            }
        } else {
            print_usage(std::cerr);
            return 2;
        }
    }

    if (!adapter_index) {
        print_usage(std::cerr);
        return 2;
    }
    if (persistent && !resume) {
        print_usage(std::cerr);
        return 2;
    }
    if (appstore && appstore_add) {
        print_usage(std::cerr);
        return 2;
    }
    if ((appstore || appstore_add) && (!resume || enter_pin)) {
        print_usage(std::cerr);
        return 2;
    }

    if (::geteuid() != 0) {
        std::cerr << "control must be run as root.\n";
        return 2;
    }

    if (enter_pin) {
        ScopedFd tty_fd(::open("/dev/tty", O_RDONLY | O_CLOEXEC));
        if (!tty_fd || ::isatty(tty_fd.get()) != 1) {
            std::cerr << "The code must be typed on a local terminal.\n";
            return 2;
        }
    }

    std::optional<AppStoreRun> appstore_run;
    struct AppStoreScrubber {
        std::optional<AppStoreRun>& run;
        ~AppStoreScrubber() {
            if (run && !run->username.empty()) {
                OPENSSL_cleanse(run->username.data(), run->username.size());
            }
        }
    } appstore_scrubber{appstore_run};

    if (appstore || appstore_add) {
        const std::string account_path =
            !appstore_file.empty()
                ? appstore_file
                : env_or_default("AW_APPSTORE_ACCOUNT_FILE", ".awactiwow-appstore-account");
        const auto mode = appstore_add ? aw::AppStoreAccountMode::sync : aw::AppStoreAccountMode::inspect;
        appstore_run = load_appstore_run(account_path, mode);
        if (!appstore_run) {
            std::cerr << "Could not load a valid App Store account identifier from " << account_path << ".\n";
            return 1;
        }
    }

    g_persistent_mode = persistent;
    g_quit_requested = false;
    g_current_pass = 0;
    g_peer_closed_the_link = false;
    g_activation_confirmed = false;

    const auto adapter = static_cast<std::uint16_t>(*adapter_index);
    if (!power_off_bluez_adapter(adapter)) {
        std::cerr << "BlueZ did not release the selected controller (adapter " << adapter << ").\n";
        return 1;
    }
    BluezPowerOffGuard bluez_guard(adapter);

    auto transport = open_channel_retry(adapter, 12);
    if (!transport) {
        return 1;
    }
    reset_controller_best_effort(*transport);

    if (!resume) {
        std::optional<HciSetupBeacon> beacon;
        std::array<std::uint8_t, 12> setup_binding{};
        bool have_binding = false;

        try {
            for (int window = 1; window <= 3; ++window) {
                beacon = hci_scan_setup_beacon(*transport, std::chrono::seconds(25));
                if (beacon && extract_setup_binding(beacon->service_data, setup_binding)) {
                    have_binding = true;
                    break;
                }
                beacon.reset();
                std::cout << "SETUP BEACON: nothing in " << window << "/3 windows"
                          << (window < 3 ? "; continuing scan.\n" : ".\n") << std::flush;
            }
        } catch (const std::exception& ex) {
            std::cerr << "Setup beacon scan failed: " << safe_text(ex.what()) << ".\n";
            return 1;
        }

        if (!beacon || !have_binding) {
            std::cerr << "No complete setup beacon.\n";
            return 1;
        }

        const char* addr_type_label =
            (beacon->address_type == 0x00) ? "public" :
            (beacon->address_type == 0x01) ? "random" : "other";
        std::cout << "Setup beacon selected (rssi=" << beacon->rssi
                  << " addr_type=" << addr_type_label
                  << " service_data_bytes=" << beacon->service_data.size() << ")\n"
                  << std::flush;

        return run_probe(adapter,
                         beacon->address,
                         beacon->address_type,
                         0x00,
                         &setup_binding,
                         enter_pin,
                         std::move(transport));
    }

    const std::string bond_path = env_or_default("AW_BOND_FILE", ".awactiwow-bond");
    const std::string pairing_path = bond_path + ".pairing";
    const std::string bond_key_path = env_or_default("AW_BOND_KEY_FILE", ".awactiwow-bond-key");

    aw::BondStoreKey bond_key{};
    try {
        bond_key = aw::load_or_create_bond_key(bond_key_path);
    } catch (const std::exception& ex) {
        std::cerr << "Could not load bond store key: " << safe_text(ex.what()) << ".\n";
        return 1;
    }

    for (int pass = 1; persistent || pass <= 6; ++pass) {
        g_current_pass = pass;
        g_peer_closed_the_link = false;
        g_activation_confirmed = false;

        if (pump_idle_control(persistent, pass)) {
            return 0;
        }

        std::optional<aw::BondRecord> bond;
        std::optional<aw::PairingRecord> pairing;
        try {
            bond = aw::load_bond(bond_path, bond_key);
            pairing = aw::load_pairing_record(pairing_path, bond_key);
        } catch (const std::exception& ex) {
            std::cerr << "Could not read bond/pairing records: " << safe_text(ex.what()) << ".\n";
            return 1;
        }
        if (!bond || !pairing) {
            std::cerr << "Missing bond or pairing record; run initial pairing first.\n";
            return 1;
        }

        if (!transport) {
            std::this_thread::sleep_for(std::chrono::seconds(4));
            transport = open_channel_retry(adapter, 12);
            if (!transport) {
                return 1;
            }
            reset_controller_best_effort(*transport);
        }

        std::optional<ResolvedPeer> peer;
        try {
            peer = hci_resolve_bonded_peer(*transport, *bond, std::chrono::seconds(45), persistent, pass);
        } catch (const std::exception& ex) {
            std::cerr << "Bonded peer scan failed: " << safe_text(ex.what()) << ".\n";
            return 1;
        }

        if (!peer) {
            if (pump_idle_control(persistent, pass)) {
                return 0;
            }
            continue;
        }

        const AppStoreRun* appstore_ptr = appstore_run ? &(*appstore_run) : nullptr;
        int rc = run_probe(adapter,
                           peer->address,
                           peer->address_type,
                           0x01,
                           nullptr,
                           false,
                           std::move(transport),
                           &(*bond),
                           &(*pairing),
                           appstore_ptr);

        if (g_activation_confirmed) {
            std::cout << "PAIRED RECONNECT: activation is confirmed; the Watch closed the link to finish onboarding. Done.\n";
            return 0;
        }
        if (g_peer_closed_the_link) {
            rc = 75;
        }
        if (persistent) {
            if (g_quit_requested) {
                return 0;
            }
            std::cout << "PAIRED RECONNECT: pass " << pass << " exited with code " << rc
                      << "; continuing in persistent mode.\n";
            continue;
        }
        if (g_quit_requested) {
            return 0;
        }
        if (rc != 75) {
            return rc;
        }
        std::cout << "PAIRED RECONNECT: reconnecting (pass " << pass << " ended early).\n";
    }

    std::cerr << "PAIRED RECONNECT: the reconnect budget is exhausted; wake the Watch and retry.\n";
    return 1;
}

}  // namespace aw::cli
