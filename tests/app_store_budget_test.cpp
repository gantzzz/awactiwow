#include "aw/app_store_budget.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
using Clock = std::chrono::steady_clock;
Clock::time_point t(std::int64_t seconds) { return Clock::time_point{} + std::chrono::seconds(seconds); }
}  // namespace

int main() {
    const auto sent = t(1000);
    {
        // Without fragments the request dies strictly after the 90 s silence window.
        check(!aw::app_store_reply_expired(t(1089), sent, std::nullopt), "89 s without progress still waits");
        check(!aw::app_store_reply_expired(t(1090), sent, std::nullopt), "exactly 90 s without progress still waits");
        check(aw::app_store_reply_expired(t(1091), sent, std::nullopt), "91 s without progress fails the request");
    }
    {
        // Any fragment on the lane extends the wait (live 2026-11-17: six slow parts).
        check(!aw::app_store_reply_expired(t(1150), sent, t(1060)), "a fragment at 60 s extends the first window");
        check(!aw::app_store_reply_expired(t(1249), sent, t(1159)), "a fragment at 159 s extends deeper");
        check(aw::app_store_reply_expired(t(1250), sent, t(1159)), "91 s after the last fragment the request fails");
    }
    {
        // Progress older than the send does not shorten the window.
        check(!aw::app_store_reply_expired(t(1090), sent, t(900)), "stale progress keeps the send as the anchor");
        check(aw::app_store_reply_expired(t(1091), sent, t(900)), "stale progress still fails after 90 s");
    }
    {
        // The 420 s cap bounds the whole request even with fresh progress.
        check(!aw::app_store_reply_expired(t(1420), sent, t(1419)), "the request may live up to the 420 s cap");
        check(aw::app_store_reply_expired(t(1421), sent, t(1419)), "past the cap the request fails despite fresh progress");
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
