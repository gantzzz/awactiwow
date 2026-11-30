#include "aw/smp_session.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

void wipe_span(std::span<std::uint8_t> bytes) noexcept {
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
    }
}

[[nodiscard]] bool constant_time_equal_16(std::span<const std::uint8_t, 16> lhs,
                                          std::span<const std::uint8_t, 16> rhs) noexcept {
    return CRYPTO_memcmp(lhs.data(), rhs.data(), 16U) == 0;
}

[[nodiscard]] std::array<std::uint8_t, 16> generate_nonce_16() {
    std::array<std::uint8_t, 16> nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        OPENSSL_cleanse(nonce.data(), nonce.size());
        throw std::runtime_error("RAND_bytes failed while generating SMP nonce");
    }
    return nonce;
}

}  // namespace

SmpSession::SmpSession(smp_p256::KeyPair local_key, LocalIdentity local_identity,
                       std::uint8_t peer_connection_address_type,
                       std::span<const std::uint8_t, 6> peer_connection_address)
    : local_key_(std::move(local_key)),
      local_identity_(local_identity),
      peer_connection_address_type_(peer_connection_address_type) {
    std::copy(peer_connection_address.begin(), peer_connection_address.end(),
              peer_connection_address_.begin());
}

std::unique_ptr<SmpSession> SmpSession::create(
    smp_p256::KeyPair local_key,
    std::span<const std::uint8_t, AppleLeScOobData::value_length> local_oob_randomizer,
    AppleLeScOobData::Value peer_oob_randomizer,
    AppleLeScOobData::Value peer_oob_confirmation,
    LocalIdentity local_identity,
    std::uint8_t peer_connection_address_type,
    std::span<const std::uint8_t, 6> peer_connection_address) {
    if (local_identity.address_type > 1U || peer_connection_address_type > 1U) {
        throw std::invalid_argument("SMP address_type must be 0 (public) or 1 (random)");
    }

    auto session = std::unique_ptr<SmpSession>(new SmpSession(
        std::move(local_key), local_identity, peer_connection_address_type, peer_connection_address));
    std::copy(local_oob_randomizer.begin(), local_oob_randomizer.end(),
              session->local_oob_randomizer_.begin());
    session->peer_oob_randomizer_ = peer_oob_randomizer;
    session->peer_oob_confirmation_ = peer_oob_confirmation;
    return session;
}

SmpSession::~SmpSession() {
    wipe_span(local_oob_randomizer_);
    wipe_span(peer_oob_randomizer_);
    wipe_span(peer_oob_confirmation_);
    wipe_span(local_identity_.identity_resolving_key);
    wipe_span(local_nonce_);
    wipe_span(peer_nonce_);
    wipe_span(mac_key_);
    wipe_span(pending_ltk_);
    if (bond_.has_value()) {
        wipe_span(bond_->long_term_key);
        wipe_span(bond_->peer_identity_resolving_key);
    }
}

std::array<std::uint8_t, 7> SmpSession::typed_address(
    std::span<const std::uint8_t, 6> address, std::uint8_t type) const {
    std::array<std::uint8_t, 7> typed{};
    std::copy(address.begin(), address.end(), typed.begin());
    typed[6] = type;
    return typed;
}

std::vector<std::uint8_t> SmpSession::pairing_request() const {
    return BluetoothSmpCodec::create_pairing_request().encode();
}

const SmpBond& SmpSession::bond() const {
    if (!bond_.has_value()) {
        throw std::logic_error("SMP bond is not available yet");
    }
    return *bond_;
}

const BluetoothSmpCodec::PairingFeatures& SmpSession::pairing_response() const {
    return response_;
}

std::vector<std::uint8_t> SmpSession::start_link_encryption(std::uint16_t handle) {
    if (stage_ != SmpStage::AwaitingLinkEncryption) {
        throw std::logic_error("SMP session is not awaiting link encryption");
    }
    return link_.start(handle, pending_ltk_);
}

void SmpSession::observe_controller(std::span<const std::uint8_t> h4_event) {
    if (stage_ != SmpStage::AwaitingLinkEncryption) {
        throw std::logic_error("SMP session is not awaiting link encryption");
    }
    link_.observe(h4_event);
    if (link_.encrypted()) {
        stage_ = SmpStage::AwaitingIdentity;
    }
}

std::vector<std::vector<std::uint8_t>> SmpSession::handle(std::span<const std::uint8_t> pdu) {
    if (pdu.empty()) {
        throw std::invalid_argument("empty SMP PDU");
    }

    switch (stage_) {
        case SmpStage::AwaitingResponse: {
            const auto parsed = BluetoothSmpCodec::parse_pairing_response(pdu);
            if (parsed.maximum_encryption_key_size != BluetoothSmpCodec::maximum_encryption_key_size ||
                (parsed.initiator_key_distribution & BluetoothSmpCodec::key_distribution_identity) == 0U ||
                (parsed.responder_key_distribution & BluetoothSmpCodec::key_distribution_identity) == 0U) {
                throw std::invalid_argument("SMP Pairing Response lacks required 16B key or IRK distribution");
            }
            response_ = parsed;
            stage_ = SmpStage::AwaitingPublicKey;
            const auto local_pub = local_key_.public_key();
            return {BluetoothSmpCodec::encode_pairing_public_key(local_pub)};
        }

        case SmpStage::AwaitingPublicKey: {
            const auto peer_pub = BluetoothSmpCodec::parse_pairing_public_key(pdu);
            const std::span<const std::uint8_t, smp_crypto::p256_value_length> peer_x(
                peer_pub.data(), smp_crypto::p256_value_length);
            auto expected_confirm = smp_crypto::f4(peer_x, peer_x, peer_oob_randomizer_, 0U);
            const bool confirmed = constant_time_equal_16(expected_confirm, peer_oob_confirmation_);
            wipe_span(expected_confirm);
            if (!confirmed) {
                stage_ = SmpStage::AwaitingResponse;
                throw std::invalid_argument("peer OOB confirmation check failed");
            }
            peer_public_key_ = peer_pub;
            local_nonce_ = generate_nonce_16();
            stage_ = SmpStage::AwaitingNonce;
            return {BluetoothSmpCodec::encode_pairing_random(local_nonce_)};
        }

        case SmpStage::AwaitingNonce: {
            const auto peer_nonce = BluetoothSmpCodec::parse_pairing_random(pdu);
            peer_nonce_ = peer_nonce;

            auto dh_key = local_key_.shared_secret(peer_public_key_);
            const auto local_typed = typed_address(local_identity_.address, local_identity_.address_type);
            const auto peer_typed = typed_address(peer_connection_address_, peer_connection_address_type_);

            auto f5_out = smp_crypto::f5(dh_key, local_nonce_, peer_nonce_, local_typed, peer_typed);
            wipe_span(dh_key);
            mac_key_ = f5_out.mac_key;
            wipe_span(f5_out.mac_key);
            wipe_span(f5_out.ltk);

            const std::array<std::uint8_t, 3> local_iocap = {
                BluetoothSmpCodec::io_capability_display_yes_no,
                BluetoothSmpCodec::oob_data_present,
                BluetoothSmpCodec::auth_sc_mitm_bond_ct2,
            };
            auto local_check = smp_crypto::f6(mac_key_, local_nonce_, peer_nonce_,
                                              peer_oob_randomizer_, local_iocap,
                                              local_typed, peer_typed);
            stage_ = SmpStage::AwaitingDhKeyCheck;
            auto encoded = BluetoothSmpCodec::encode_pairing_dhkey_check(local_check);
            wipe_span(local_check);
            return {std::move(encoded)};
        }

        case SmpStage::AwaitingDhKeyCheck: {
            auto peer_check = BluetoothSmpCodec::parse_pairing_dhkey_check(pdu);
            const auto local_typed = typed_address(local_identity_.address, local_identity_.address_type);
            const auto peer_typed = typed_address(peer_connection_address_, peer_connection_address_type_);
            const std::array<std::uint8_t, 3> peer_iocap = {
                response_.io_capability,
                response_.oob_data_flag,
                response_.authentication_requirements,
            };

            auto expected_check = smp_crypto::f6(mac_key_, peer_nonce_, local_nonce_,
                                                 local_oob_randomizer_, peer_iocap,
                                                 peer_typed, local_typed);
            const bool verified = constant_time_equal_16(expected_check, peer_check);
            wipe_span(expected_check);
            wipe_span(peer_check);
            if (!verified) {
                throw std::invalid_argument("peer SMP DHKey check failed");
            }

            auto dh_key = local_key_.shared_secret(peer_public_key_);
            auto f5_out = smp_crypto::f5(dh_key, local_nonce_, peer_nonce_, local_typed, peer_typed);
            wipe_span(dh_key);
            pending_ltk_ = f5_out.ltk;
            wipe_span(f5_out.mac_key);
            wipe_span(f5_out.ltk);

            stage_ = SmpStage::AwaitingLinkEncryption;
            return {};
        }

        case SmpStage::AwaitingLinkEncryption:
            throw std::logic_error("refusing SMP PDU before LE link encryption completes");

        case SmpStage::AwaitingIdentity: {
            const auto peer_irk = BluetoothSmpCodec::parse_identity_information(pdu);
            SmpBond pending_bond{};
            pending_bond.peer_identity_resolving_key = peer_irk;
            pending_bond.encryption_key_size = response_.maximum_encryption_key_size;
            pending_bond.long_term_key = pending_ltk_;
            bond_ = pending_bond;
            wipe_span(pending_bond.long_term_key);
            stage_ = SmpStage::AwaitingIdentityAddress;
            return {};
        }

        case SmpStage::AwaitingIdentityAddress: {
            const auto peer_addr = BluetoothSmpCodec::parse_identity_address_information(pdu);
            bond_->peer_identity_address_type = peer_addr.address_type;
            bond_->peer_identity_address = peer_addr.address;
            stage_ = SmpStage::Bonded;
            return {
                BluetoothSmpCodec::encode_identity_information(local_identity_.identity_resolving_key),
                BluetoothSmpCodec::encode_identity_address_information(
                    local_identity_.address_type, local_identity_.address),
            };
        }

        case SmpStage::Bonded:
            throw std::logic_error("SMP session is already bonded");
    }

    throw std::logic_error("unreachable SMP stage");
}

}  // namespace aw
