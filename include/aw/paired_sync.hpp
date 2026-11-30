#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// NanoPreferencesSync payloads that publish PairedSync state on
// com.apple.private.alloy.preferencessync.pairedsync. Nothing here opens a socket.
inline constexpr std::string_view kPairedSyncService = "com.apple.private.alloy.preferencessync.pairedsync";
inline constexpr std::string_view kPreferenceSyncService = "com.apple.private.alloy.preferencessync";
inline constexpr std::string_view kPairedSyncDomain = "com.apple.pairedsync";
inline constexpr std::string_view kWatchSyncStateKey = "PSYWatchSyncState";
inline constexpr std::string_view kWatchSyncClientStateKey = "PSYWatchSyncClientState";
inline constexpr std::string_view kNanoPrefSyncDomain = "com.apple.nanoprefsyncd";
inline constexpr std::string_view kPastInitialSyncKey = "past-initial-sync";

inline constexpr int kPairedSyncUserDefaultsType = 0;
inline constexpr int kPairedSyncBackupType = 2;

// The Watch reports these completion values (PairedSyncPeerProgress).
inline constexpr int kPairedSyncProgressComplete = 3;
inline constexpr int kPairedSyncGlobalProgressComplete = 100;
inline constexpr int kWatchPairedSyncCompleteState = 1;

struct PairedSyncKey {
    std::string key;
    std::vector<std::uint8_t> value;
    bool has_two_way_sync = false;
    bool two_way_sync = false;
    bool has_timestamp = false;
    double timestamp = 0.0;
};

struct PairedSyncMessage {
    double timestamp = 0.0;
    std::string domain;
    std::vector<PairedSyncKey> keys;
};

[[nodiscard]] bool paired_sync_is_service(std::string_view topic);
[[nodiscard]] bool paired_sync_is_inbound_user_defaults(int protobuf_type);

[[nodiscard]] std::vector<std::uint8_t> encode_paired_sync(const PairedSyncMessage& message);
// Lax inbound decode: any domain and key set is accepted; only the shape
// (finite timestamp, non-empty domain, at least one key) is enforced.
[[nodiscard]] PairedSyncMessage decode_paired_sync(std::span<const std::uint8_t> payload);

// Publication used by SEND_PREPARE_INITIAL_SYNC: syncProgressState 2/0 with
// the InitialSync activity label (native NR WaitForSyncToStart gate).
[[nodiscard]] PairedSyncMessage paired_sync_initial_sync_started(double apple_reference_timestamp);
// Publication used by SEND_PAIRED_SYNC_COMPLETION: 3/100/3.
[[nodiscard]] PairedSyncMessage paired_sync_initial_sync_completion(double apple_reference_timestamp);
// kNPSInitialSyncKey publication: com.apple.nanoprefsyncd past-initial-sync = true.
[[nodiscard]] PairedSyncMessage paired_sync_nanoprefsyncd_completion(double apple_reference_timestamp);

// Strict schema of our completion publication (reference
// UserDefaultsMessage.isInitialSyncCompletion).
[[nodiscard]] bool paired_sync_is_initial_sync_completion(const PairedSyncMessage& message);

// Accumulates the Watch's two independently published PSY defaults.
class PairedSyncPeerProgress {
public:
    void accept(const PairedSyncMessage& message);
    [[nodiscard]] bool complete() const;

private:
    bool has_watch_progress_ = false;
    int watch_progress_ = 0;
    bool has_global_progress_ = false;
    int global_progress_ = 0;
    bool has_client_progress_ = false;
    int client_progress_ = 0;
    double watch_timestamp_ = 0.0;
    double client_timestamp_ = 0.0;
};

}  // namespace aw
