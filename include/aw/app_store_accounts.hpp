#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

enum class AppStoreAccountKind { idms, itunes_store };
enum class AppStoreAccountRequestKind { inventory, add_idms, add_itunes_store };
enum class AppStoreAccountTransitionKind { ignored, send_request, complete, failed };

// inspect: one correlated read-only fetch, then an aggregate report; no write
// is ever encoded. sync: fetch first, add only records that are missing for
// the same account identifier, read back after every add, fail closed on any
// foreign or unusable existing record (never deletes or rewrites).
enum class AppStoreAccountMode { inspect, sync };

inline constexpr const char* kAccountSyncService = "com.apple.private.alloy.accountssync";

struct AppStoreAccountRequest {
    AppStoreAccountRequestKind kind = AppStoreAccountRequestKind::inventory;
    std::string message_uuid;
    std::vector<std::uint8_t> payload;
};

struct AppStoreAccountInventory {
    bool idms_present = false;
    bool idms_username_matches = false;
    bool idms_username_differs = false;
    bool idms_active = false;
    bool idms_authenticated = false;
    bool idms_properties_valid = false;
    bool itunes_store_present = false;
    bool itunes_store_username_matches = false;
    bool itunes_store_username_differs = false;
    bool itunes_store_active = false;
    bool itunes_store_authenticated = false;
    bool itunes_store_app_store_media = false;
};

struct AppStoreAccountReply {
    bool is_reply = false;
    bool correlated = false;
    bool success = false;
    bool already_exists = false;
    bool has_inventory = false;
    AppStoreAccountInventory inventory;
    // Apple error constants from the reply (domain/code are protocol status,
    // never account values; they are safe to log for diagnosis).
    bool has_error = false;
    std::string error_domain;
    std::optional<std::int64_t> error_code;
};

struct AppStoreAccountTransition {
    AppStoreAccountTransitionKind kind = AppStoreAccountTransitionKind::ignored;
    std::optional<AppStoreAccountRequest> request;
    std::string summary;
};

[[nodiscard]] std::optional<std::string> parse_app_store_username_config(std::string_view content);
[[nodiscard]] std::vector<std::uint8_t> encode_app_store_account_fetch(
    const std::string& message_uuid);
[[nodiscard]] std::vector<std::uint8_t> encode_app_store_account_add(
    AppStoreAccountKind kind, const std::string& username, const std::string& message_uuid);
[[nodiscard]] AppStoreAccountReply decode_app_store_account_reply(
    std::span<const std::uint8_t> payload, const std::string& expected_message_uuid,
    const std::string& expected_username);

class AppStoreAccountSync {
public:
    explicit AppStoreAccountSync(std::string username,
                                 AppStoreAccountMode mode = AppStoreAccountMode::inspect);
    ~AppStoreAccountSync();
    AppStoreAccountSync(const AppStoreAccountSync&) = delete;
    AppStoreAccountSync& operator=(const AppStoreAccountSync&) = delete;
    AppStoreAccountSync(AppStoreAccountSync&&) = delete;
    AppStoreAccountSync& operator=(AppStoreAccountSync&&) = delete;

    [[nodiscard]] std::optional<AppStoreAccountRequest> start_session();
    [[nodiscard]] AppStoreAccountTransition accept_reply(std::span<const std::uint8_t> payload);
    void restart_session();
    [[nodiscard]] bool complete() const noexcept;
    [[nodiscard]] bool failed() const noexcept;
    [[nodiscard]] std::string_view username() const noexcept;

private:
    enum class State {
        idle,
        waiting_inventory,
        waiting_add_idms,
        waiting_add_itunes_store,
        waiting_intermediate_inventory,
        waiting_final_inventory,
        complete,
        failed,
    };
    [[nodiscard]] AppStoreAccountRequest make_inventory_request();
    [[nodiscard]] AppStoreAccountRequest make_add_request(AppStoreAccountKind kind);
    [[nodiscard]] AppStoreAccountRequest make_verification_request(bool final_verification);
    [[nodiscard]] AppStoreAccountTransition fail(std::string summary);

    std::string username_;
    std::string expected_message_uuid_;
    State state_ = State::idle;
    AppStoreAccountMode mode_ = AppStoreAccountMode::inspect;
    bool idms_add_attempted_ = false;
    bool itunes_add_attempted_ = false;
};

}  // namespace aw
