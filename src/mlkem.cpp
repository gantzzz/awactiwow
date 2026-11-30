#include "aw/mlkem.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>

namespace aw::mlkem {
namespace {

constexpr const char* kAlgorithmName = "ML-KEM-1024";

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept { EVP_PKEY_CTX_free(ctx); }
};

using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueEvpPkeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

std::optional<EncapsulationResult> encapsulate_with_pkey(EVP_PKEY* pkey) {
    if (pkey == nullptr) {
        return std::nullopt;
    }

    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr));
    if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) != 1) {
        return std::nullopt;
    }

    EncapsulationResult result{};
    std::size_t ct_len = result.ciphertext.size();
    std::size_t ss_len = result.shared_secret.size();

    if (EVP_PKEY_encapsulate(
            ctx.get(),
            result.ciphertext.data(),
            &ct_len,
            result.shared_secret.data(),
            &ss_len) != 1 ||
        ct_len != kMlKem1024CiphertextLength ||
        ss_len != kMlKemSharedSecretLength) {
        OPENSSL_cleanse(result.shared_secret.data(), result.shared_secret.size());
        OPENSSL_cleanse(result.ciphertext.data(), result.ciphertext.size());
        return std::nullopt;
    }

    return result;
}

}  // namespace

struct PrivateKey::Impl {
    UniqueEvpPkey pkey;
};

PrivateKey::PrivateKey(Impl* impl) noexcept : impl_(impl) {}

PrivateKey::~PrivateKey() {
    reset();
}

PrivateKey::PrivateKey(PrivateKey&& other) noexcept
    : impl_(std::exchange(other.impl_, nullptr)) {}

PrivateKey& PrivateKey::operator=(PrivateKey&& other) noexcept {
    if (this != &other) {
        reset();
        impl_ = std::exchange(other.impl_, nullptr);
    }
    return *this;
}

void PrivateKey::reset() noexcept {
    delete impl_;
    impl_ = nullptr;
}

bool PrivateKey::valid() const noexcept {
    return impl_ != nullptr && impl_->pkey != nullptr;
}

std::optional<PrivateKey> PrivateKey::generate() {
    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, kAlgorithmName, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
        return std::nullopt;
    }

    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw) != 1 || raw == nullptr) {
        EVP_PKEY_free(raw);
        return std::nullopt;
    }

    auto impl = std::make_unique<Impl>();
    impl->pkey.reset(raw);
    return PrivateKey(impl.release());
}

std::optional<PrivateKey> PrivateKey::from_seed(std::span<const std::uint8_t, kMlKemSeedLength> seed) {
    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, kAlgorithmName, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
        return std::nullopt;
    }

    std::array<std::uint8_t, kMlKemSeedLength> seed_copy{};
    std::copy(seed.begin(), seed.end(), seed_copy.begin());

    struct CleanseGuard {
        std::array<std::uint8_t, kMlKemSeedLength>& buf;
        ~CleanseGuard() { OPENSSL_cleanse(buf.data(), buf.size()); }
    } cleanse{seed_copy};

    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_ML_KEM_SEED, seed_copy.data(), seed_copy.size()),
        OSSL_PARAM_construct_end(),
    };

    if (EVP_PKEY_CTX_set_params(ctx.get(), params) != 1) {
        return std::nullopt;
    }

    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw) != 1 || raw == nullptr) {
        EVP_PKEY_free(raw);
        return std::nullopt;
    }

    auto impl = std::make_unique<Impl>();
    impl->pkey.reset(raw);
    return PrivateKey(impl.release());
}

std::array<std::uint8_t, kMlKem1024PublicKeyLength> PrivateKey::public_key() const {
    if (!valid()) {
        throw std::runtime_error("ML-KEM-1024 PrivateKey is not valid");
    }

    std::array<std::uint8_t, kMlKem1024PublicKeyLength> out{};
    std::size_t out_len = 0;
    if (EVP_PKEY_get_octet_string_param(
            impl_->pkey.get(), OSSL_PKEY_PARAM_PUB_KEY, out.data(), out.size(), &out_len) != 1 ||
        out_len != kMlKem1024PublicKeyLength) {
        throw std::runtime_error("failed to extract ML-KEM-1024 public key");
    }
    return out;
}

std::array<std::uint8_t, kMlKemSeedLength> PrivateKey::seed() const {
    if (!valid()) {
        throw std::runtime_error("ML-KEM-1024 PrivateKey is not valid");
    }

    std::array<std::uint8_t, kMlKemSeedLength> out{};
    std::size_t out_len = 0;
    if (EVP_PKEY_get_octet_string_param(
            impl_->pkey.get(), OSSL_PKEY_PARAM_ML_KEM_SEED, out.data(), out.size(), &out_len) != 1 ||
        out_len != kMlKemSeedLength) {
        OPENSSL_cleanse(out.data(), out.size());
        throw std::runtime_error("failed to extract ML-KEM-1024 seed");
    }
    return out;
}

std::optional<EncapsulationResult> PrivateKey::encapsulate() const {
    if (!valid()) {
        return std::nullopt;
    }
    return encapsulate_with_pkey(impl_->pkey.get());
}

std::optional<std::array<std::uint8_t, kMlKemSharedSecretLength>> PrivateKey::decapsulate(
    std::span<const std::uint8_t, kMlKem1024CiphertextLength> ciphertext) const {
    if (!valid()) {
        return std::nullopt;
    }

    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, impl_->pkey.get(), nullptr));
    if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) != 1) {
        return std::nullopt;
    }

    std::array<std::uint8_t, kMlKemSharedSecretLength> secret{};
    std::size_t secret_len = secret.size();
    if (EVP_PKEY_decapsulate(
            ctx.get(), secret.data(), &secret_len, ciphertext.data(), ciphertext.size()) != 1 ||
        secret_len != kMlKemSharedSecretLength) {
        OPENSSL_cleanse(secret.data(), secret.size());
        return std::nullopt;
    }

    return secret;
}

std::optional<EncapsulationResult> encapsulate_to_public_key(
    std::span<const std::uint8_t, kMlKem1024PublicKeyLength> public_key) {
    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, kAlgorithmName, nullptr));
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) {
        return std::nullopt;
    }

    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY,
            const_cast<std::uint8_t*>(public_key.data()),
            public_key.size()),
        OSSL_PARAM_construct_end(),
    };

    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) != 1 || raw == nullptr) {
        EVP_PKEY_free(raw);
        return std::nullopt;
    }
    UniqueEvpPkey pkey(raw);

    UniqueEvpPkeyCtx check_ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
    if (!check_ctx) {
        return std::nullopt;
    }
    const int check_rc = EVP_PKEY_public_check(check_ctx.get());
    if (check_rc != 1 && check_rc != -2) {
        return std::nullopt;
    }

    return encapsulate_with_pkey(pkey.get());
}

}  // namespace aw::mlkem
