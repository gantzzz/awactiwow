#include "aw/ike_pairing_engine.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {

namespace {

constexpr std::size_t kIkeHeaderLength = 28;
constexpr std::size_t kMaxEngineReceipts = 128;

std::array<std::uint8_t, 32> sha256_fingerprint(std::span<const std::uint8_t> packet) {
    std::array<std::uint8_t, 32> digest{};
    unsigned int digest_len = 0;
    if (EVP_Digest(packet.data(), packet.size(), digest.data(), &digest_len, EVP_sha256(),
                   nullptr) != 1 ||
        digest_len != digest.size()) {
        throw std::runtime_error("SHA-256 fingerprint computation failed");
    }
    return digest;
}

bool spi_matches(std::span<const std::uint8_t> packet, const IkeSaKeys::Spi& spi) noexcept {
    return packet.size() >= spi.size() &&
           std::equal(spi.begin(), spi.end(), packet.begin());
}

}  // namespace

IkePairingEngine::PinChallenge::~PinChallenge() {
    if (!salt.empty()) {
        OPENSSL_cleanse(salt.data(), salt.size());
    }
    OPENSSL_cleanse(setup.data(), setup.size());
}

IkePairingEngine::IkePairingEngine(std::span<const std::uint8_t, 12> setup_binding) {
    std::copy(setup_binding.begin(), setup_binding.end(), setup_.begin());
}

IkePairingEngine::~IkePairingEngine() {
    OPENSSL_cleanse(setup_.data(), setup_.size());
}

std::unique_ptr<IkePairingEngine> IkePairingEngine::create(
    std::span<const std::uint8_t, 12> setup_binding) {
    std::unique_ptr<IkePairingEngine> engine(new IkePairingEngine(setup_binding));
    engine->control_ = IkeControlSession::create();
    return engine;
}

IkePairingStage IkePairingEngine::stage() const noexcept {
    if (pin_) {
        switch (pin_->stage()) {
            case IkePinStage::SaInit:
                return IkePairingStage::PinSaInit;
            case IkePinStage::AdditionalKeyExchange:
                return IkePairingStage::PinKeyExchange;
            case IkePinStage::Share:
                return IkePairingStage::PinShare;
            case IkePinStage::Confirmation:
                return IkePairingStage::PinConfirmation;
            case IkePinStage::Authentication:
                return IkePairingStage::PinAuthentication;
            case IkePinStage::Authenticated:
                return IkePairingStage::PinAuthenticated;
            case IkePinStage::NotifyCollecting:
                return IkePairingStage::PrivateNotifies;
            case IkePinStage::NotifiesExchanged:
                return IkePairingStage::PrivateNotifiesExchanged;
        }
    }

    if (deriving_) {
        return IkePairingStage::DerivingPin;
    }

    switch (control_->stage()) {
        case IkeControlStage::SaInit:
            return IkePairingStage::ControlSaInit;
        case IkeControlStage::AdditionalKeyExchange:
            return IkePairingStage::ControlKeyExchange;
        case IkeControlStage::Authentication:
            return IkePairingStage::ControlAuthentication;
        case IkeControlStage::SelectingCode:
            return IkePairingStage::SelectingCode;
        case IkeControlStage::PinRequired:
            return IkePairingStage::PinRequired;
    }
    return IkePairingStage::ControlSaInit;
}

std::vector<std::uint8_t> IkePairingEngine::start() const {
    return control_->start();
}

IkePairingEngine::PinChallenge IkePairingEngine::prepare_pin() {
    if (stage() != IkePairingStage::PinRequired) {
        throw std::logic_error("pairing engine is not in PinRequired stage");
    }
    auto salt = control_->pin_salt();
    deriving_ = true;
    return PinChallenge{std::move(salt), setup_};
}

std::vector<std::uint8_t> IkePairingEngine::finish_pin_derivation(
    std::span<const std::uint8_t> pin_ascii_digits) {
    if (!deriving_ || pin_) {
        throw std::logic_error("pairing engine is not deriving PIN material");
    }
    auto pin = IkePinSession::create(pin_ascii_digits, control_->pin_salt(), setup_);
    auto framed = pin->start();
    deriving_ = false;
    pin_ = std::move(pin);
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkePairingEngine::begin_private_notifies() {
    if (!pin_ || pin_->stage() != IkePinStage::Authenticated) {
        throw std::logic_error("PIN SA is not authenticated for private notifies");
    }
    return pin_->begin_private_notifies();
}

std::vector<std::vector<std::uint8_t>> IkePairingEngine::resend_pairing_oob() {
    if (!pin_) {
        throw std::logic_error("PIN SA has not been started");
    }
    return pin_->resend_pairing_oob();
}

std::vector<std::vector<std::uint8_t>> IkePairingEngine::receive(
    std::span<const std::uint8_t> bytes) {
    if (bytes.size() > UikeStreamDecoder::kMaxChunkLength) {
        throw std::invalid_argument("pairing engine chunk exceeds uIKE limit");
    }

    auto decoded = decoder_.push(bytes);
    std::vector<std::vector<std::uint8_t>> output;

    for (const auto& packet : decoded) {
        if (packet.size() < kIkeHeaderLength) {
            throw std::invalid_argument("decoded IKE packet shorter than header");
        }

        const auto fingerprint = sha256_fingerprint(packet);
        const auto it = std::find_if(receipts_.begin(), receipts_.end(),
                                     [&](const auto& entry) { return entry.first == fingerprint; });
        if (it != receipts_.end()) {
            output.insert(output.end(), it->second.begin(), it->second.end());
            continue;
        }

        std::vector<std::vector<std::uint8_t>> replies;
        if (spi_matches(packet, control_->initiator_spi())) {
            replies = control_->handle_decoded_packet(packet);
        } else if (pin_ && spi_matches(packet, pin_->initiator_spi())) {
            replies = pin_->handle_decoded_packet(packet);
        } else {
            throw std::invalid_argument("decoded packet has unknown initiator SPI");
        }

        if (receipts_.size() >= kMaxEngineReceipts) {
            throw std::runtime_error("pairing engine retransmission cache full");
        }
        receipts_.emplace_back(fingerprint, replies);
        output.insert(output.end(), std::make_move_iterator(replies.begin()),
                      std::make_move_iterator(replies.end()));
    }

    return output;
}

bool IkePairingEngine::oob_resend_acked() const noexcept {
    return pin_ ? pin_->oob_resend_acked() : false;
}

const PeerPairingSummary* IkePairingEngine::peer_notify_summary() const noexcept {
    return pin_ ? pin_->peer_notify_summary() : nullptr;
}

LocalPairingMaterial* IkePairingEngine::local_pairing_material() noexcept {
    return pin_ ? pin_->local_pairing_material() : nullptr;
}

const std::vector<std::uint8_t>* IkePairingEngine::peer_bluetooth_oob() const noexcept {
    return pin_ ? pin_->peer_bluetooth_oob() : nullptr;
}

const std::vector<std::uint8_t>* IkePairingEngine::peer_class_d_keys() const noexcept {
    return pin_ ? pin_->peer_class_d_keys() : nullptr;
}

const std::vector<std::uint8_t>* IkePairingEngine::peer_class_c_keys() const noexcept {
    return pin_ ? pin_->peer_class_c_keys() : nullptr;
}

const std::vector<std::uint8_t>* IkePairingEngine::peer_identity() const noexcept {
    return pin_ ? pin_->peer_identity() : nullptr;
}

}  // namespace aw
