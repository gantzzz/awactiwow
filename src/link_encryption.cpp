#include "aw/link_encryption.hpp"

#include "aw/hci.hpp"

#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::uint16_t kHciLeStartEncryptionOpcode = 0x2019U;

}  // namespace

[[noreturn]] void LeLinkEncryption::fail(const char* message) {
    phase_ = LeLinkPhase::Failed;
    throw std::runtime_error(message);
}

std::vector<std::uint8_t> LeLinkEncryption::start(
    std::uint16_t handle, std::span<const std::uint8_t, 16> long_term_key) {
    if (phase_ != LeLinkPhase::Idle) {
        throw std::logic_error("LeLinkEncryption::start called outside Idle phase");
    }

    auto command = hci_le_start_encryption(handle, long_term_key);
    handle_ = handle;
    phase_ = LeLinkPhase::Pending;
    return command;
}

std::uint16_t LeLinkEncryption::handle() const {
    if (phase_ == LeLinkPhase::Idle) {
        throw std::logic_error("LeLinkEncryption::handle called in Idle phase");
    }
    return handle_;
}

void LeLinkEncryption::observe(std::span<const std::uint8_t> h4_event) {
    if (phase_ == LeLinkPhase::Encrypted) {
        return;
    }
    if (phase_ != LeLinkPhase::Pending) {
        throw std::logic_error("LeLinkEncryption::observe called outside Pending/Encrypted phase");
    }

    if (const auto status = parse_hci_command_status(h4_event)) {
        if (status->opcode == kHciLeStartEncryptionOpcode && status->status != 0U) {
            fail("HCI LE Start Encryption rejected in Command Status");
        }
        return;
    }

    if (const auto disc = parse_disconnection_complete(h4_event)) {
        if (disc->handle == handle_) {
            fail("Connection disconnected during LE link encryption");
        }
        return;
    }

    if (const auto enc = parse_encryption_change(h4_event)) {
        if (enc->handle == handle_) {
            if (enc->status != 0U || enc->enabled == 0U) {
                fail("HCI Encryption Change failed or reported encryption disabled");
            }
            phase_ = LeLinkPhase::Encrypted;
        }
        return;
    }

    if (const auto refresh = parse_encryption_key_refresh(h4_event)) {
        if (refresh->handle == handle_) {
            if (refresh->status != 0U) {
                fail("HCI Encryption Key Refresh Complete failed");
            }
            phase_ = LeLinkPhase::Encrypted;
        }
        return;
    }
}

}  // namespace aw
