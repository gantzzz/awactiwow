#pragma once

#include <chrono>
#include <optional>

namespace aw {

// Progress-aware reply budget for the App Store request lanes (live 2026-11-17):
// the Watch can answer in slow fragments with ~40 s stalls between parts, so a
// fixed window aborts runs while data is still arriving. Any fragment on the
// lane counts as progress; the request fails only after 90 s of real silence,
// bounded by a 7-minute cap for the whole request.
inline constexpr std::chrono::seconds kAppStoreReplySilence{90};
inline constexpr std::chrono::seconds kAppStoreReplyCap{420};

[[nodiscard]] inline bool app_store_reply_expired(
    std::chrono::steady_clock::time_point now,
    std::chrono::steady_clock::time_point sent_at,
    const std::optional<std::chrono::steady_clock::time_point>& last_progress_at) {
    const auto anchor = last_progress_at && *last_progress_at > sent_at ? *last_progress_at : sent_at;
    return now - anchor > kAppStoreReplySilence || now - sent_at > kAppStoreReplyCap;
}

}  // namespace aw
