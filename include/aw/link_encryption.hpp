#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace aw {

enum class LeLinkPhase {
    Idle,
    Pending,
    Encrypted,
    Failed,
};

// Initiator-side wait for HCI LE Start Encryption. The command uses RAND=0 and
// EDIV=0. This object never opens a controller and never logs the key.
class LeLinkEncryption final {
public:
    [[nodiscard]] std::vector<std::uint8_t> start(
        std::uint16_t handle, std::span<const std::uint8_t, 16> long_term_key);
    void observe(std::span<const std::uint8_t> h4_event);
    [[nodiscard]] LeLinkPhase phase() const noexcept { return phase_; }
    [[nodiscard]] bool encrypted() const noexcept { return phase_ == LeLinkPhase::Encrypted; }
    [[nodiscard]] std::uint16_t handle() const;

private:
    [[noreturn]] void fail(const char* message);

    LeLinkPhase phase_ = LeLinkPhase::Idle;
    std::uint16_t handle_ = 0;
};

}  // namespace aw
