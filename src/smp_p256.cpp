#include "aw/smp_p256.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>

namespace aw::smp_p256 {
namespace {

constexpr std::size_t kUncompressedPointSize = 1U + kPublicSize;

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* key) const noexcept { EVP_PKEY_free(key); }
};
struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept { EVP_PKEY_CTX_free(ctx); }
};
struct EcGroupDeleter {
    void operator()(EC_GROUP* group) const noexcept { EC_GROUP_free(group); }
};
struct EcPointDeleter {
    void operator()(EC_POINT* point) const noexcept { EC_POINT_free(point); }
};
struct BnDeleter {
    void operator()(BIGNUM* bn) const noexcept { BN_clear_free(bn); }
};
struct BnCtxDeleter {
    void operator()(BN_CTX* ctx) const noexcept { BN_CTX_free(ctx); }
};
struct ParamBldDeleter {
    void operator()(OSSL_PARAM_BLD* bld) const noexcept { OSSL_PARAM_BLD_free(bld); }
};
struct ParamDeleter {
    void operator()(OSSL_PARAM* params) const noexcept { OSSL_PARAM_free(params); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EcGroupPtr = std::unique_ptr<EC_GROUP, EcGroupDeleter>;
using EcPointPtr = std::unique_ptr<EC_POINT, EcPointDeleter>;
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;
using ParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, ParamBldDeleter>;
using ParamPtr = std::unique_ptr<OSSL_PARAM, ParamDeleter>;

template <std::size_t N>
struct CleanseGuard {
    std::array<std::uint8_t, N>& target;
    ~CleanseGuard() { OPENSSL_cleanse(target.data(), target.size()); }
};

}  // namespace

struct KeyPair::Impl {
    EvpPkeyPtr pkey;
};

KeyPair::KeyPair(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
KeyPair::~KeyPair() = default;
KeyPair::KeyPair(KeyPair&&) noexcept = default;
KeyPair& KeyPair::operator=(KeyPair&&) noexcept = default;

KeyPair KeyPair::generate() {
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!ctx) {
        throw std::runtime_error("failed to create OpenSSL EC keygen context");
    }

    char group_name[] = "prime256v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_params(ctx.get(), params) != 1) {
        throw std::runtime_error("failed to initialize P-256 key generation");
    }

    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw_pkey) != 1 || raw_pkey == nullptr) {
        throw std::runtime_error("P-256 key generation failed");
    }

    auto impl = std::make_unique<Impl>();
    impl->pkey.reset(raw_pkey);
    return KeyPair(std::move(impl));
}

KeyPair KeyPair::for_test_vectors(std::span<const std::uint8_t, kScalarSize> scalar_le) {
    std::array<std::uint8_t, kScalarSize> scalar_be{};
    CleanseGuard<kScalarSize> scalar_guard{scalar_be};
    std::reverse_copy(scalar_le.begin(), scalar_le.end(), scalar_be.begin());

    BnPtr priv_bn(BN_bin2bn(scalar_be.data(), static_cast<int>(scalar_be.size()), nullptr));
    if (!priv_bn) {
        throw std::runtime_error("failed to construct BIGNUM for P-256 scalar");
    }
    BN_set_flags(priv_bn.get(), BN_FLG_CONSTTIME);

    EcGroupPtr group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    if (!group) {
        throw std::runtime_error("failed to create prime256v1 EC_GROUP");
    }

    const BIGNUM* order = EC_GROUP_get0_order(group.get());
    if (order == nullptr) {
        throw std::runtime_error("failed to query prime256v1 curve order");
    }
    if (BN_is_zero(priv_bn.get()) || BN_cmp(priv_bn.get(), order) >= 0) {
        throw std::invalid_argument("P-256 test-vector scalar out of range [1, n-1]");
    }

    EcPointPtr pub_pt(EC_POINT_new(group.get()));
    BnCtxPtr bn_ctx(BN_CTX_new());
    if (!pub_pt || !bn_ctx) {
        throw std::runtime_error("failed to allocate EC_POINT or BN_CTX");
    }
    if (EC_POINT_mul(group.get(), pub_pt.get(), priv_bn.get(), nullptr, nullptr, bn_ctx.get()) != 1) {
        throw std::runtime_error("P-256 base-point scalar multiplication failed");
    }

    std::array<std::uint8_t, kUncompressedPointSize> pub_oct{};
    if (EC_POINT_point2oct(group.get(), pub_pt.get(), POINT_CONVERSION_UNCOMPRESSED,
                           pub_oct.data(), pub_oct.size(), bn_ctx.get()) != kUncompressedPointSize) {
        throw std::runtime_error("failed to serialize derived P-256 public point");
    }

    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                         pub_oct.data(), pub_oct.size()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, priv_bn.get()) != 1) {
        throw std::runtime_error("failed to build P-256 key parameters");
    }

    ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    EvpPkeyCtxPtr from_ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!params || !from_ctx || EVP_PKEY_fromdata_init(from_ctx.get()) != 1) {
        throw std::runtime_error("failed to initialize EVP_PKEY_fromdata for P-256");
    }

    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_fromdata(from_ctx.get(), &raw_pkey, EVP_PKEY_KEYPAIR, params.get()) != 1 ||
        raw_pkey == nullptr) {
        throw std::runtime_error("failed to import P-256 keypair");
    }

    EvpPkeyPtr pkey(raw_pkey);
    EvpPkeyCtxPtr check_ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
    if (!check_ctx || EVP_PKEY_check(check_ctx.get()) != 1) {
        throw std::invalid_argument("P-256 keypair validation failed");
    }

    auto impl = std::make_unique<Impl>();
    impl->pkey = std::move(pkey);
    return KeyPair(std::move(impl));
}

PublicKey KeyPair::public_key() const {
    if (!impl_ || !impl_->pkey) {
        throw std::logic_error("cannot read public_key from moved-from KeyPair");
    }

    std::array<std::uint8_t, kUncompressedPointSize> oct{};
    std::size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(impl_->pkey.get(), OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                        oct.data(), oct.size(), &len) != 1 ||
        len != kUncompressedPointSize || oct[0] != 0x04U) {
        throw std::runtime_error("failed to export uncompressed P-256 public key");
    }

    PublicKey pub_le{};
    std::reverse_copy(oct.begin() + 1, oct.begin() + 1 + kScalarSize, pub_le.begin());
    std::reverse_copy(oct.begin() + 1 + kScalarSize, oct.end(), pub_le.begin() + kScalarSize);
    return pub_le;
}

Scalar KeyPair::shared_secret(std::span<const std::uint8_t, kPublicSize> peer_le) const {
    if (!impl_ || !impl_->pkey) {
        throw std::logic_error("cannot compute shared_secret on moved-from KeyPair");
    }

    std::array<std::uint8_t, kUncompressedPointSize> peer_oct{};
    peer_oct[0] = 0x04U;
    std::reverse_copy(peer_le.begin(), peer_le.begin() + kScalarSize, peer_oct.begin() + 1);
    std::reverse_copy(peer_le.begin() + kScalarSize, peer_le.end(), peer_oct.begin() + 1 + kScalarSize);

    EcGroupPtr group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    EcPointPtr peer_pt(group ? EC_POINT_new(group.get()) : nullptr);
    BnCtxPtr bn_ctx(BN_CTX_new());
    if (!group || !peer_pt || !bn_ctx) {
        throw std::runtime_error("failed to allocate P-256 curve objects for peer validation");
    }

    if (EC_POINT_oct2point(group.get(), peer_pt.get(), peer_oct.data(), peer_oct.size(), bn_ctx.get()) != 1 ||
        EC_POINT_is_at_infinity(group.get(), peer_pt.get()) != 0 ||
        EC_POINT_is_on_curve(group.get(), peer_pt.get(), bn_ctx.get()) != 1) {
        throw std::invalid_argument("invalid peer P-256 public key point");
    }

    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                         peer_oct.data(), peer_oct.size()) != 1) {
        throw std::runtime_error("failed to build peer P-256 public key parameters");
    }
    ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    EvpPkeyCtxPtr from_ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!params || !from_ctx || EVP_PKEY_fromdata_init(from_ctx.get()) != 1) {
        throw std::runtime_error("failed to initialize peer EVP_PKEY_fromdata");
    }

    EVP_PKEY* raw_peer = nullptr;
    if (EVP_PKEY_fromdata(from_ctx.get(), &raw_peer, EVP_PKEY_PUBLIC_KEY, params.get()) != 1 ||
        raw_peer == nullptr) {
        throw std::invalid_argument("failed to import peer P-256 public key");
    }
    EvpPkeyPtr peer_pkey(raw_peer);

    EvpPkeyCtxPtr pub_check(EVP_PKEY_CTX_new_from_pkey(nullptr, peer_pkey.get(), nullptr));
    if (!pub_check || EVP_PKEY_public_check(pub_check.get()) != 1) {
        throw std::invalid_argument("peer P-256 public key failed validation");
    }

    EvpPkeyCtxPtr derive_ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, impl_->pkey.get(), nullptr));
    if (!derive_ctx ||
        EVP_PKEY_derive_init(derive_ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(derive_ctx.get(), peer_pkey.get()) != 1) {
        throw std::runtime_error("failed to initialize P-256 ECDH derivation");
    }

    Scalar secret_be{};
    CleanseGuard<kScalarSize> secret_guard{secret_be};
    std::size_t secret_len = secret_be.size();
    if (EVP_PKEY_derive(derive_ctx.get(), secret_be.data(), &secret_len) != 1 ||
        secret_len != kScalarSize) {
        throw std::runtime_error("P-256 ECDH derivation failed");
    }

    Scalar secret_le{};
    std::reverse_copy(secret_be.begin(), secret_be.end(), secret_le.begin());
    return secret_le;
}

}  // namespace aw::smp_p256
