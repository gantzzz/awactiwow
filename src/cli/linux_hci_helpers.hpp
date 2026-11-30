#pragma once

#include "aw/app_store_accounts.hpp"
#include "aw/hci_transport.hpp"

#include <signal.h>
#include <termios.h>

#include <array>
#include <csignal>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw::cli {

extern bool g_persistent_mode;
extern bool g_quit_requested;
extern int g_current_pass;

extern std::function<void()> g_control_dispatch;
extern std::function<void()> g_bt_cl_time_sync;
extern std::function<void(std::span<const std::uint8_t>)> g_bt_cl_service_removed;

extern bool g_peer_closed_the_link;
extern bool g_activation_confirmed;

[[nodiscard]] bool spi_nonzero(const std::array<std::uint8_t, 4>& spi);
[[nodiscard]] bool ascii_case_equals(std::string_view left, std::string_view right);
void log_unhandled_cid(std::uint16_t cid, std::span<const std::uint8_t> payload);
[[nodiscard]] std::vector<std::uint8_t> att_reply(std::span<const std::uint8_t> request);

/// Six-digit PIN reader on /dev/tty with terminal echo disabled and key material cleansed on drop.
class LocalPinEntry {
public:
    LocalPinEntry();
    ~LocalPinEntry();

    LocalPinEntry(const LocalPinEntry&) = delete;
    LocalPinEntry& operator=(const LocalPinEntry&) = delete;

    [[nodiscard]] bool cancelled() const noexcept;
    [[nodiscard]] bool poll();
    [[nodiscard]] bool take_rejection() noexcept;
    [[nodiscard]] std::span<const std::uint8_t> digits() const;
    void wipe() noexcept;

private:
    void fail_closed();
    void restore_terminal() noexcept;

    int fd_ = -1;
    bool armed_ = false;
    bool signal_armed_ = false;
    bool ready_ = false;
    bool overflow_ = false;
    bool rejected_ = false;
    std::size_t count_ = 0;
    std::array<char, 6> digits_{};
    termios saved_{};
    struct sigaction previous_int_ {};
};

struct HostIdentity {
    std::array<std::uint8_t, 6> address{};
    std::array<std::uint8_t, 16> irk{};
};

[[nodiscard]] HostIdentity load_or_create_host_identity();
[[nodiscard]] std::array<std::uint8_t, 16> load_or_create_ids_device_uuid();

/// App Store account-sync configuration for one resumed control session.
struct AppStoreRun {
    aw::AppStoreAccountMode mode = aw::AppStoreAccountMode::inspect;
    std::string username;
};

[[nodiscard]] const char* appstore_request_kind_name(aw::AppStoreAccountRequestKind kind);

/// One FE25 setup beacon found by a direct LE scan on the user channel.
struct HciSetupBeacon {
    std::array<std::uint8_t, 6> address{};
    std::uint8_t address_type = 0;
    int rssi = 0;
    std::vector<std::uint8_t> service_data;
};

int leconnect_command(int argc, char** argv);
int btcl_command(int argc, char** argv);
int control_command(int argc, char** argv);

}  // namespace aw::cli
