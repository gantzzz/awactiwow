#include "aw/ike_keys.hpp"

#include "aw/crypto.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kIkeKeyMaterialLength = 264;
constexpr std::size_t kMaxAdditionalExchangeSecretLength = 1024;

template <typename Container>
class ScopedWipe {
public:
    explicit ScopedWipe(Container& target) noexcept : target_(&target) {}
    ScopedWipe(const ScopedWipe&) = delete;
    ScopedWipe& operator=(const ScopedWipe&) = delete;

    ~ScopedWipe() {
        if (target_ != nullptr && !target_->empty()) {
            OPENSSL_cleanse(target_->data(), target_->size() * sizeof(typename Container::value_type));
        }
    }

private:
    Container* target_;
};

IkeSaKeys::DigestKey fold_ppk_digest_key(
    std::span<const std::uint8_t, 64> ppk,
    const IkeSaKeys::DigestKey& current_key) {
    std::array<std::uint8_t, 65> input{};
    ScopedWipe wipe_input(input);
    std::copy(current_key.begin(), current_key.end(), input.begin());
    input.back() = 0x01;
    return hmac_sha512(ppk, input);
}

}  // namespace

IkeSaKeys::IkeSaKeys(
    const Spi& initiator_spi,
    const Spi& responder_spi,
    const Nonce& initiator_nonce,
    const Nonce& responder_nonce)
    : initiator_spi_(initiator_spi),
      responder_spi_(responder_spi),
      initiator_nonce_(initiator_nonce),
      responder_nonce_(responder_nonce) {}

IkeSaKeys::~IkeSaKeys() {
    OPENSSL_cleanse(sk_d_.data(), sk_d_.size());
    OPENSSL_cleanse(sk_ei_.data(), sk_ei_.size());
    OPENSSL_cleanse(sk_er_.data(), sk_er_.size());
    OPENSSL_cleanse(sk_pi_.data(), sk_pi_.size());
    OPENSSL_cleanse(sk_pr_.data(), sk_pr_.size());
}

void IkeSaKeys::expand(std::span<const std::uint8_t, 64> skeyseed) {
    std::array<std::uint8_t, 80> seed{};
    std::copy(initiator_nonce_.begin(), initiator_nonce_.end(), seed.begin());
    std::copy(responder_nonce_.begin(), responder_nonce_.end(), seed.begin() + 32);
    std::copy(initiator_spi_.begin(), initiator_spi_.end(), seed.begin() + 64);
    std::copy(responder_spi_.begin(), responder_spi_.end(), seed.begin() + 72);

    std::vector<std::uint8_t> material = prf_plus_sha512(skeyseed, seed, kIkeKeyMaterialLength);
    ScopedWipe wipe_material(material);

    if (material.size() != kIkeKeyMaterialLength) {
        throw std::runtime_error("unexpected IKEv2 key material length");
    }

    auto cursor = material.begin();
    std::copy_n(cursor, sk_d_.size(), sk_d_.begin());
    cursor += static_cast<std::ptrdiff_t>(sk_d_.size());
    std::copy_n(cursor, sk_ei_.size(), sk_ei_.begin());
    cursor += static_cast<std::ptrdiff_t>(sk_ei_.size());
    std::copy_n(cursor, sk_er_.size(), sk_er_.begin());
    cursor += static_cast<std::ptrdiff_t>(sk_er_.size());
    std::copy_n(cursor, sk_pi_.size(), sk_pi_.begin());
    cursor += static_cast<std::ptrdiff_t>(sk_pi_.size());
    std::copy_n(cursor, sk_pr_.size(), sk_pr_.begin());
}

std::unique_ptr<IkeSaKeys> IkeSaKeys::from_x448(
    std::span<const std::uint8_t, 56> private_key,
    std::span<const std::uint8_t, 56> peer_public_key,
    const Spi& initiator_spi,
    const Spi& responder_spi,
    const Nonce& initiator_nonce,
    const Nonce& responder_nonce) {
    std::array<std::uint8_t, kX448SharedSecretLength> shared =
        x448_shared_secret(private_key, peer_public_key);
    ScopedWipe wipe_shared(shared);

    std::array<std::uint8_t, 64> nonces{};
    std::copy(initiator_nonce.begin(), initiator_nonce.end(), nonces.begin());
    std::copy(responder_nonce.begin(), responder_nonce.end(), nonces.begin() + 32);

    std::array<std::uint8_t, kHmacSha512Length> skeyseed = hmac_sha512(nonces, shared);
    ScopedWipe wipe_skeyseed(skeyseed);

    std::unique_ptr<IkeSaKeys> keys(
        new IkeSaKeys(initiator_spi, responder_spi, initiator_nonce, responder_nonce));
    keys->expand(skeyseed);
    return keys;
}

std::unique_ptr<IkeSaKeys> IkeSaKeys::after_additional_exchange(
    std::span<const std::uint8_t> shared_secret) const {
    if (shared_secret.empty() || shared_secret.size() > kMaxAdditionalExchangeSecretLength) {
        throw std::invalid_argument("additional exchange shared_secret size must be in [1, 1024]");
    }

    std::vector<std::uint8_t> message;
    message.reserve(shared_secret.size() + initiator_nonce_.size() + responder_nonce_.size());
    ScopedWipe wipe_message(message);

    message.insert(message.end(), shared_secret.begin(), shared_secret.end());
    message.insert(message.end(), initiator_nonce_.begin(), initiator_nonce_.end());
    message.insert(message.end(), responder_nonce_.begin(), responder_nonce_.end());

    std::array<std::uint8_t, kHmacSha512Length> skeyseed = hmac_sha512(sk_d_, message);
    ScopedWipe wipe_skeyseed(skeyseed);

    std::unique_ptr<IkeSaKeys> keys(
        new IkeSaKeys(initiator_spi_, responder_spi_, initiator_nonce_, responder_nonce_));
    keys->expand(skeyseed);
    return keys;
}

std::unique_ptr<IkeSaKeys> IkeSaKeys::after_ppk(
    std::span<const std::uint8_t, 64> ppk) const {
    std::unique_ptr<IkeSaKeys> keys(
        new IkeSaKeys(initiator_spi_, responder_spi_, initiator_nonce_, responder_nonce_));
    keys->sk_ei_ = sk_ei_;
    keys->sk_er_ = sk_er_;
    keys->sk_d_ = fold_ppk_digest_key(ppk, sk_d_);
    keys->sk_pi_ = fold_ppk_digest_key(ppk, sk_pi_);
    keys->sk_pr_ = fold_ppk_digest_key(ppk, sk_pr_);
    return keys;
}

}  // namespace aw
