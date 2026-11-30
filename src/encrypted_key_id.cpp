#include "aw/encrypted_key_id.hpp"

#include "aw/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kX25519KeyLength = 32;
constexpr std::size_t kSha256Length = 32;
constexpr std::uint8_t kEncryptedKeyIdVersion = 0x01;
constexpr std::uint8_t kIkeIdKeyIdType = 11;
constexpr std::uint8_t kHpkeModePsk = 0x01;

constexpr std::string_view kHpkeVersion = "HPKE-v1";
constexpr std::string_view kHpkeInfo = "Encrypted Identifier for IKEv2";
constexpr std::array<std::uint8_t, 5> kKemSuiteId{'K', 'E', 'M', 0x00, 0x20};
constexpr std::array<std::uint8_t, 10> kHpkeSuiteId{
    'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x03, 0x00, 0x02};

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept { EVP_PKEY_CTX_free(ctx); }
};

using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueEvpPkeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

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

const std::uint8_t* non_null_bytes(std::span<const std::uint8_t> data) noexcept {
    static constexpr std::uint8_t kEmptySentinel = 0;
    return data.empty() ? &kEmptySentinel : data.data();
}

std::span<const std::uint8_t> as_bytes(std::string_view sv) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size()};
}

std::array<std::uint8_t, kSha256Length> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message) {
    std::array<std::uint8_t, kSha256Length> mac{};
    std::size_t mac_len = 0;
    if (EVP_Q_mac(
            nullptr,
            "HMAC",
            nullptr,
            "SHA256",
            nullptr,
            non_null_bytes(key),
            key.size(),
            non_null_bytes(message),
            message.size(),
            mac.data(),
            mac.size(),
            &mac_len) == nullptr ||
        mac_len != kSha256Length) {
        OPENSSL_cleanse(mac.data(), mac.size());
        throw std::runtime_error("HMAC-SHA256 failed");
    }
    return mac;
}

void append_bytes(std::vector<std::uint8_t>& out, std::span<const std::uint8_t> in) {
    out.insert(out.end(), in.begin(), in.end());
}

std::array<std::uint8_t, kSha256Length> labeled_extract_sha256(
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> suite_id,
    std::string_view label,
    std::span<const std::uint8_t> ikm) {
    std::array<std::uint8_t, kSha256Length> zero_salt{};
    const std::span<const std::uint8_t> effective_salt =
        salt.empty() ? std::span<const std::uint8_t>(zero_salt) : salt;

    std::vector<std::uint8_t> labeled_ikm;
    labeled_ikm.reserve(kHpkeVersion.size() + suite_id.size() + label.size() + ikm.size());
    ScopedWipe wipe_ikm(labeled_ikm);

    append_bytes(labeled_ikm, as_bytes(kHpkeVersion));
    append_bytes(labeled_ikm, suite_id);
    append_bytes(labeled_ikm, as_bytes(label));
    append_bytes(labeled_ikm, ikm);

    return hmac_sha256(effective_salt, labeled_ikm);
}

std::array<std::uint8_t, kSha256Length> labeled_expand_sha256_32(
    std::span<const std::uint8_t> prk,
    std::span<const std::uint8_t> suite_id,
    std::string_view label,
    std::span<const std::uint8_t> info) {
    constexpr std::uint16_t kOutLen = 32;
    std::vector<std::uint8_t> labeled_info;
    labeled_info.reserve(2 + kHpkeVersion.size() + suite_id.size() + label.size() + info.size() + 1);
    ScopedWipe wipe_info(labeled_info);

    labeled_info.push_back(static_cast<std::uint8_t>((kOutLen >> 8) & 0xffu));
    labeled_info.push_back(static_cast<std::uint8_t>(kOutLen & 0xffu));
    append_bytes(labeled_info, as_bytes(kHpkeVersion));
    append_bytes(labeled_info, suite_id);
    append_bytes(labeled_info, as_bytes(label));
    append_bytes(labeled_info, info);
    labeled_info.push_back(0x01);

    return hmac_sha256(prk, labeled_info);
}

std::array<std::uint8_t, kHmacSha512Length> labeled_extract_sha512(
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> suite_id,
    std::string_view label,
    std::span<const std::uint8_t> ikm) {
    std::array<std::uint8_t, kHmacSha512Length> zero_salt{};
    const std::span<const std::uint8_t> effective_salt =
        salt.empty() ? std::span<const std::uint8_t>(zero_salt) : salt;

    std::vector<std::uint8_t> labeled_ikm;
    labeled_ikm.reserve(kHpkeVersion.size() + suite_id.size() + label.size() + ikm.size());
    ScopedWipe wipe_ikm(labeled_ikm);

    append_bytes(labeled_ikm, as_bytes(kHpkeVersion));
    append_bytes(labeled_ikm, suite_id);
    append_bytes(labeled_ikm, as_bytes(label));
    append_bytes(labeled_ikm, ikm);

    return hmac_sha512(effective_salt, labeled_ikm);
}

template <std::size_t L>
std::array<std::uint8_t, L> labeled_expand_sha512(
    std::span<const std::uint8_t> prk,
    std::span<const std::uint8_t> suite_id,
    std::string_view label,
    std::span<const std::uint8_t> info) {
    static_assert(L >= 1 && L <= kHmacSha512Length);

    std::vector<std::uint8_t> labeled_info;
    labeled_info.reserve(2 + kHpkeVersion.size() + suite_id.size() + label.size() + info.size() + 1);
    ScopedWipe wipe_info(labeled_info);

    labeled_info.push_back(static_cast<std::uint8_t>((L >> 8) & 0xffu));
    labeled_info.push_back(static_cast<std::uint8_t>(L & 0xffu));
    append_bytes(labeled_info, as_bytes(kHpkeVersion));
    append_bytes(labeled_info, suite_id);
    append_bytes(labeled_info, as_bytes(label));
    append_bytes(labeled_info, info);
    labeled_info.push_back(0x01);

    std::array<std::uint8_t, kHmacSha512Length> full = hmac_sha512(prk, labeled_info);
    ScopedWipe wipe_full(full);

    std::array<std::uint8_t, L> out{};
    std::copy_n(full.begin(), L, out.begin());
    return out;
}

UniqueEvpPkey import_x25519_private(std::span<const std::uint8_t, kX25519KeyLength> priv) {
    UniqueEvpPkey pkey(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, priv.data(), priv.size()));
    if (!pkey) {
        throw std::invalid_argument("invalid X25519 private key");
    }
    return pkey;
}

UniqueEvpPkey import_x25519_public(std::span<const std::uint8_t, kX25519KeyLength> pub) {
    UniqueEvpPkey pkey(EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, nullptr, pub.data(), pub.size()));
    if (!pkey) {
        throw std::invalid_argument("invalid X25519 public key");
    }
    return pkey;
}

std::array<std::uint8_t, kX25519KeyLength> x25519_public_from_private(const EVP_PKEY* priv) {
    std::array<std::uint8_t, kX25519KeyLength> pub{};
    std::size_t pub_len = pub.size();
    if (EVP_PKEY_get_raw_public_key(priv, pub.data(), &pub_len) != 1 || pub_len != kX25519KeyLength) {
        throw std::invalid_argument("failed to derive X25519 public key");
    }
    return pub;
}

std::array<std::uint8_t, kX25519KeyLength> x25519_dh(const EVP_PKEY* priv, const EVP_PKEY* peer) {
    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new(const_cast<EVP_PKEY*>(priv), nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(ctx.get(), const_cast<EVP_PKEY*>(peer)) != 1) {
        throw std::invalid_argument("failed to initialize X25519 DH");
    }

    std::array<std::uint8_t, kX25519KeyLength> dh{};
    std::size_t dh_len = dh.size();
    if (EVP_PKEY_derive(ctx.get(), dh.data(), &dh_len) != 1 || dh_len != kX25519KeyLength) {
        OPENSSL_cleanse(dh.data(), dh.size());
        throw std::invalid_argument("X25519 DH derivation failed");
    }

    std::uint8_t nonzero_acc = 0;
    for (const std::uint8_t b : dh) {
        nonzero_acc |= b;
    }
    if (nonzero_acc == 0) {
        OPENSSL_cleanse(dh.data(), dh.size());
        throw std::invalid_argument("X25519 DH produced all-zero shared secret");
    }

    return dh;
}

struct HpkeKeyAndNonce {
    std::array<std::uint8_t, kAes256KeyLength> key{};
    std::array<std::uint8_t, kAesGcmNonceLength> nonce{};

    ~HpkeKeyAndNonce() {
        OPENSSL_cleanse(key.data(), key.size());
        OPENSSL_cleanse(nonce.data(), nonce.size());
    }
};

HpkeKeyAndNonce derive_hpke_psk_key_nonce(
    std::span<const std::uint8_t, kX25519KeyLength> dh,
    std::span<const std::uint8_t, kX25519KeyLength> enc,
    std::span<const std::uint8_t, kX25519KeyLength> recipient_public,
    std::span<const std::uint8_t, 32> initiator_nonce,
    std::span<const std::uint8_t, 32> responder_nonce,
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 8> responder_spi) {
    std::array<std::uint8_t, 2 * kX25519KeyLength> kem_context{};
    std::copy(enc.begin(), enc.end(), kem_context.begin());
    std::copy(recipient_public.begin(), recipient_public.end(), kem_context.begin() + kX25519KeyLength);

    std::array<std::uint8_t, kSha256Length> eae_prk =
        labeled_extract_sha256({}, kKemSuiteId, "eae_prk", dh);
    ScopedWipe wipe_eae(eae_prk);

    std::array<std::uint8_t, kSha256Length> shared_secret =
        labeled_expand_sha256_32(eae_prk, kKemSuiteId, "shared_secret", kem_context);
    ScopedWipe wipe_shared(shared_secret);

    std::array<std::uint8_t, 64> psk{};
    ScopedWipe wipe_psk(psk);
    std::copy(initiator_nonce.begin(), initiator_nonce.end(), psk.begin());
    std::copy(responder_nonce.begin(), responder_nonce.end(), psk.begin() + 32);

    std::array<std::uint8_t, 16> psk_id{};
    std::copy(initiator_spi.begin(), initiator_spi.end(), psk_id.begin());
    std::copy(responder_spi.begin(), responder_spi.end(), psk_id.begin() + 8);

    std::array<std::uint8_t, kHmacSha512Length> psk_id_hash =
        labeled_extract_sha512({}, kHpkeSuiteId, "psk_id_hash", psk_id);
    std::array<std::uint8_t, kHmacSha512Length> info_hash =
        labeled_extract_sha512({}, kHpkeSuiteId, "info_hash", as_bytes(kHpkeInfo));

    std::array<std::uint8_t, 1 + 2 * kHmacSha512Length> key_schedule_context{};
    key_schedule_context[0] = kHpkeModePsk;
    std::copy(psk_id_hash.begin(), psk_id_hash.end(), key_schedule_context.begin() + 1);
    std::copy(info_hash.begin(), info_hash.end(), key_schedule_context.begin() + 1 + kHmacSha512Length);

    std::array<std::uint8_t, kHmacSha512Length> secret =
        labeled_extract_sha512(shared_secret, kHpkeSuiteId, "secret", psk);
    ScopedWipe wipe_secret(secret);

    HpkeKeyAndNonce out{};
    out.key = labeled_expand_sha512<kAes256KeyLength>(secret, kHpkeSuiteId, "key", key_schedule_context);
    out.nonce = labeled_expand_sha512<kAesGcmNonceLength>(secret, kHpkeSuiteId, "base_nonce", key_schedule_context);
    return out;
}

}  // namespace

std::array<std::uint8_t, kEncryptedKeyIdPlaintextLength> encrypted_key_id_plaintext(
    std::span<const std::uint8_t, 16> identity_uuid,
    std::span<const std::uint8_t, 79> padding) {
    std::array<std::uint8_t, kEncryptedKeyIdPlaintextLength> out{};
    out[0] = kEncryptedKeyIdVersion;
    std::copy(identity_uuid.begin(), identity_uuid.end(), out.begin() + 1);
    std::copy(padding.begin(), padding.end(), out.begin() + 17);
    return out;
}

std::array<std::uint8_t, kEncryptedKeyIdLength> seal_encrypted_key_id(
    std::span<const std::uint8_t, 32> recipient_public,
    std::string_view service_key_id,
    std::span<const std::uint8_t, 32> initiator_nonce,
    std::span<const std::uint8_t, 32> responder_nonce,
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, kEncryptedKeyIdPlaintextLength> plaintext,
    std::span<const std::uint8_t, 32> ephemeral_private) {
    if (service_key_id.empty()) {
        throw std::invalid_argument("service_key_id must be non-empty");
    }

    UniqueEvpPkey eph_priv = import_x25519_private(ephemeral_private);
    UniqueEvpPkey recip_pub = import_x25519_public(recipient_public);

    std::array<std::uint8_t, kX25519KeyLength> enc = x25519_public_from_private(eph_priv.get());
    std::array<std::uint8_t, kX25519KeyLength> dh = x25519_dh(eph_priv.get(), recip_pub.get());
    ScopedWipe wipe_dh(dh);

    HpkeKeyAndNonce kn = derive_hpke_psk_key_nonce(
        dh, enc, recipient_public, initiator_nonce, responder_nonce, initiator_spi, responder_spi);

    Aes256GcmCiphertext sealed = encrypt_aes_256_gcm(
        kn.key, kn.nonce, plaintext, as_bytes(service_key_id));
    if (sealed.ciphertext.size() != kEncryptedKeyIdPlaintextLength) {
        throw std::runtime_error("unexpected AES-256-GCM ciphertext length");
    }

    std::array<std::uint8_t, kEncryptedKeyIdLength> out{};
    std::copy(enc.begin(), enc.end(), out.begin());
    std::copy(sealed.ciphertext.begin(), sealed.ciphertext.end(), out.begin() + kX25519KeyLength);
    std::copy(sealed.tag.begin(), sealed.tag.end(), out.begin() + kX25519KeyLength + kEncryptedKeyIdPlaintextLength);
    return out;
}

std::array<std::uint8_t, 16> open_encrypted_key_id(
    std::span<const std::uint8_t, 32> recipient_private,
    std::string_view service_key_id,
    std::span<const std::uint8_t, 32> initiator_nonce,
    std::span<const std::uint8_t, 32> responder_nonce,
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, kEncryptedKeyIdLength> sealed,
    std::span<const std::uint8_t, 16> expected_uuid) {
    if (service_key_id.empty()) {
        throw std::invalid_argument("service_key_id must be non-empty");
    }

    const std::span<const std::uint8_t, 32> enc = sealed.subspan<0, 32>();
    const std::span<const std::uint8_t, 96> ciphertext = sealed.subspan<32, 96>();
    const std::span<const std::uint8_t, 16> tag = sealed.subspan<128, 16>();

    UniqueEvpPkey recip_priv = import_x25519_private(recipient_private);
    UniqueEvpPkey peer_enc = import_x25519_public(enc);

    std::array<std::uint8_t, kX25519KeyLength> recipient_public = x25519_public_from_private(recip_priv.get());
    std::array<std::uint8_t, kX25519KeyLength> dh = x25519_dh(recip_priv.get(), peer_enc.get());
    ScopedWipe wipe_dh(dh);

    HpkeKeyAndNonce kn = derive_hpke_psk_key_nonce(
        dh, enc, recipient_public, initiator_nonce, responder_nonce, initiator_spi, responder_spi);

    std::optional<std::vector<std::uint8_t>> plaintext = decrypt_aes_256_gcm(
        kn.key, kn.nonce, ciphertext, tag, as_bytes(service_key_id));
    if (!plaintext.has_value()) {
        throw std::invalid_argument("encrypted key ID authentication failed");
    }
    ScopedWipe wipe_pt(*plaintext);

    if (plaintext->size() != kEncryptedKeyIdPlaintextLength ||
        (*plaintext)[0] != kEncryptedKeyIdVersion ||
        CRYPTO_memcmp(plaintext->data() + 1, expected_uuid.data(), expected_uuid.size()) != 0) {
        throw std::invalid_argument("encrypted key ID plaintext validation failed");
    }

    std::array<std::uint8_t, 16> uuid{};
    std::copy_n(plaintext->begin() + 1, uuid.size(), uuid.begin());
    return uuid;
}

std::array<std::uint8_t, kEncryptedKeyIdBodyLength> encrypted_key_id_body(
    std::span<const std::uint8_t, kEncryptedKeyIdLength> sealed) {
    std::array<std::uint8_t, kEncryptedKeyIdBodyLength> body{};
    body[0] = kIkeIdKeyIdType;
    body[1] = 0x00;
    body[2] = 0x00;
    body[3] = 0x00;
    std::copy(sealed.begin(), sealed.end(), body.begin() + 4);
    return body;
}

}  // namespace aw
