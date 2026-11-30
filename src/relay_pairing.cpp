#include "aw/relay_pairing.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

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

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept { EVP_PKEY_free(pkey); }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept { EVP_PKEY_CTX_free(ctx); }
};

using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueEvpPkeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

struct KeyPair {
    std::array<std::uint8_t, RelayPairingMaterial::raw_key_length> priv{};
    std::array<std::uint8_t, RelayPairingMaterial::raw_key_length> pub{};
};

[[nodiscard]] bool is_all_zero(std::span<const std::uint8_t> bytes) noexcept {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0; });
}

[[nodiscard]] KeyPair generate_raw_keypair(int key_type) {
    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new_id(key_type, nullptr));
    if (!ctx) {
        throw std::runtime_error("failed to allocate EVP_PKEY_CTX");
    }
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        throw std::runtime_error("failed to initialize keygen context");
    }
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw_pkey) <= 0 || !raw_pkey) {
        throw std::runtime_error("failed to generate keypair");
    }
    UniqueEvpPkey pkey(raw_pkey);

    KeyPair pair{};
    std::size_t priv_len = pair.priv.size();
    std::size_t pub_len = pair.pub.size();
    if (EVP_PKEY_get_raw_private_key(pkey.get(), pair.priv.data(), &priv_len) <= 0 ||
        priv_len != pair.priv.size()) {
        OPENSSL_cleanse(pair.priv.data(), pair.priv.size());
        throw std::runtime_error("failed to extract raw private key");
    }
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pair.pub.data(), &pub_len) <= 0 ||
        pub_len != pair.pub.size()) {
        OPENSSL_cleanse(pair.priv.data(), pair.priv.size());
        OPENSSL_cleanse(pair.pub.data(), pair.pub.size());
        throw std::runtime_error("failed to extract raw public key");
    }
    return pair;
}

[[nodiscard]] KeyPair derive_public_from_private(
    int key_type, const std::array<std::uint8_t, RelayPairingMaterial::raw_key_length>& priv) {
    if (is_all_zero(priv)) {
        throw std::runtime_error("invalid all-zero private key");
    }
    UniqueEvpPkey pkey(EVP_PKEY_new_raw_private_key(key_type, nullptr, priv.data(), priv.size()));
    if (!pkey) {
        throw std::runtime_error("invalid raw private key");
    }

    KeyPair pair{};
    pair.priv = priv;
    std::size_t pub_len = pair.pub.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pair.pub.data(), &pub_len) <= 0 ||
        pub_len != pair.pub.size()) {
        OPENSSL_cleanse(pair.priv.data(), pair.priv.size());
        OPENSSL_cleanse(pair.pub.data(), pair.pub.size());
        throw std::runtime_error("failed to derive raw public key");
    }
    return pair;
}

[[nodiscard]] std::vector<std::uint8_t> encode_nrtlv_key_pair(
    std::span<const std::uint8_t, RelayPairingMaterial::raw_key_length> ed_pub,
    std::span<const std::uint8_t, RelayPairingMaterial::raw_key_length> x_pub) {
    std::vector<std::uint8_t> out;
    out.reserve(RelayPairingMaterial::public_keys_payload_length);

    out.push_back(0x01);
    out.push_back(0x00);
    out.push_back(static_cast<std::uint8_t>(RelayPairingMaterial::raw_key_length));
    out.insert(out.end(), ed_pub.begin(), ed_pub.end());

    out.push_back(0x02);
    out.push_back(0x00);
    out.push_back(static_cast<std::uint8_t>(RelayPairingMaterial::raw_key_length));
    out.insert(out.end(), x_pub.begin(), x_pub.end());

    return out;
}

}  // namespace

struct RelayPairingMaterial::Keys {
    std::array<std::uint8_t, 16> uuid{};
    KeyPair identity;
    KeyPair class_d_ed;
    KeyPair class_d_x;
    KeyPair class_c_ed;
    KeyPair class_c_x;

    void cleanse() noexcept {
        OPENSSL_cleanse(this, sizeof(*this));
    }
};

RelayPairingMaterial::RelayPairingMaterial(Keys keys) : keys_(new Keys(keys)) {
    keys.cleanse();
}

RelayPairingMaterial::~RelayPairingMaterial() {
    if (keys_ != nullptr) {
        keys_->cleanse();
        delete keys_;
        keys_ = nullptr;
    }
}

std::unique_ptr<RelayPairingMaterial> RelayPairingMaterial::generate() {
    Keys keys{};
    try {
        if (RAND_bytes(keys.uuid.data(), static_cast<int>(keys.uuid.size())) != 1) {
            throw std::runtime_error("failed to generate random UUID");
        }
        keys.uuid[6] = static_cast<std::uint8_t>((keys.uuid[6] & 0x0fU) | 0x40U);
        keys.uuid[8] = static_cast<std::uint8_t>((keys.uuid[8] & 0x3fU) | 0x80U);

        keys.identity = generate_raw_keypair(EVP_PKEY_X25519);
        keys.class_d_ed = generate_raw_keypair(EVP_PKEY_ED25519);
        keys.class_d_x = generate_raw_keypair(EVP_PKEY_X25519);
        keys.class_c_ed = generate_raw_keypair(EVP_PKEY_ED25519);
        keys.class_c_x = generate_raw_keypair(EVP_PKEY_X25519);
    } catch (...) {
        keys.cleanse();
        throw;
    }
    return std::unique_ptr<RelayPairingMaterial>(new RelayPairingMaterial(keys));
}

std::unique_ptr<RelayPairingMaterial> RelayPairingMaterial::restore(const Secrets& secrets) {
    Keys keys{};
    try {
        keys.uuid = secrets.uuid;
        keys.identity = derive_public_from_private(EVP_PKEY_X25519, secrets.identity_x25519_private);
        keys.class_d_ed = derive_public_from_private(EVP_PKEY_ED25519, secrets.class_d_ed25519_private);
        keys.class_d_x = derive_public_from_private(EVP_PKEY_X25519, secrets.class_d_x25519_private);
        keys.class_c_ed = derive_public_from_private(EVP_PKEY_ED25519, secrets.class_c_ed25519_private);
        keys.class_c_x = derive_public_from_private(EVP_PKEY_X25519, secrets.class_c_x25519_private);
    } catch (...) {
        keys.cleanse();
        throw;
    }
    return std::unique_ptr<RelayPairingMaterial>(new RelayPairingMaterial(keys));
}

std::vector<std::uint8_t> RelayPairingMaterial::identity_payload() const {
    std::vector<std::uint8_t> out;
    out.reserve(identity_payload_length);
    out.insert(out.end(), keys_->uuid.begin(), keys_->uuid.end());
    out.insert(out.end(), keys_->identity.pub.begin(), keys_->identity.pub.end());
    return out;
}

std::vector<std::uint8_t> RelayPairingMaterial::class_d_public_keys() const {
    return encode_nrtlv_key_pair(keys_->class_d_ed.pub, keys_->class_d_x.pub);
}

std::vector<std::uint8_t> RelayPairingMaterial::class_c_public_keys() const {
    return encode_nrtlv_key_pair(keys_->class_c_ed.pub, keys_->class_c_x.pub);
}

std::array<std::uint8_t, 16> RelayPairingMaterial::uuid() const {
    return keys_->uuid;
}

std::array<std::uint8_t, 32> RelayPairingMaterial::identity_x25519_private() const {
    return keys_->identity.priv;
}

std::array<std::uint8_t, 32> RelayPairingMaterial::class_d_ed25519_private() const {
    return keys_->class_d_ed.priv;
}

std::array<std::uint8_t, 32> RelayPairingMaterial::class_c_ed25519_private() const {
    return keys_->class_c_ed.priv;
}

RelayPairingMaterial::Secrets RelayPairingMaterial::secrets() const {
    Secrets out{};
    out.uuid = keys_->uuid;
    out.identity_x25519_private = keys_->identity.priv;
    out.class_d_ed25519_private = keys_->class_d_ed.priv;
    out.class_d_x25519_private = keys_->class_d_x.priv;
    out.class_c_ed25519_private = keys_->class_c_ed.priv;
    out.class_c_x25519_private = keys_->class_c_x.priv;
    return out;
}

}  // namespace aw
