#include "aw/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr int kIntMax = std::numeric_limits<int>::max();
constexpr std::size_t kMaxPrfPlusBlocks = 255;
constexpr std::size_t kMinWatchSaltLength = 32;
constexpr std::size_t kMaxWatchSaltLength = 256;
constexpr std::size_t kWatchPinDigits = 6;
constexpr std::string_view kWatchPpkInfo = "Derived IKEv2 PPK for terminus device pairing";

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept { EVP_PKEY_CTX_free(ctx); }
};

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const noexcept { EVP_CIPHER_CTX_free(ctx); }
};

using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueEvpPkeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using UniqueEvpCipherCtx = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

template <typename Container>
class ScopedWipe {
public:
    explicit ScopedWipe(Container& target) noexcept : target_(&target) {}
    ScopedWipe(const ScopedWipe&) = delete;
    ScopedWipe& operator=(const ScopedWipe&) = delete;

    void release() noexcept { target_ = nullptr; }

    ~ScopedWipe() {
        if (target_ != nullptr && !target_->empty()) {
            OPENSSL_cleanse(target_->data(), target_->size() * sizeof(typename Container::value_type));
        }
    }

private:
    Container* target_;
};

class ScopedScalarWipe {
public:
    explicit ScopedScalarWipe(void* ptr, std::size_t bytes) noexcept : ptr_(ptr), bytes_(bytes) {}
    ScopedScalarWipe(const ScopedScalarWipe&) = delete;
    ScopedScalarWipe& operator=(const ScopedScalarWipe&) = delete;

    ~ScopedScalarWipe() {
        if (ptr_ != nullptr && bytes_ > 0) {
            OPENSSL_cleanse(ptr_, bytes_);
        }
    }

private:
    void* ptr_;
    std::size_t bytes_;
};

const std::uint8_t* non_null_bytes(std::span<const std::uint8_t> data) noexcept {
    static constexpr std::uint8_t kEmptySentinel = 0;
    return data.empty() ? &kEmptySentinel : data.data();
}

void validate_int_bounded(std::size_t len, const char* label) {
    if (len > static_cast<std::size_t>(kIntMax)) {
        throw std::invalid_argument(std::string(label) + " exceeds INT_MAX");
    }
}

UniqueEvpCipherCtx init_aes_256_gcm(
    bool encrypt,
    std::span<const std::uint8_t, kAes256KeyLength> key,
    std::span<const std::uint8_t, kAesGcmNonceLength> nonce) {
    UniqueEvpCipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate EVP_CIPHER_CTX");
    }

    const EVP_CIPHER* cipher = EVP_aes_256_gcm();
    const int init_ok = encrypt
        ? EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr)
        : EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr);
    if (init_ok != 1) {
        throw std::runtime_error("failed to initialize AES-256-GCM cipher");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kAesGcmNonceLength), nullptr) != 1) {
        throw std::runtime_error("failed to set AES-256-GCM IV length");
    }

    const int key_iv_ok = encrypt
        ? EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data())
        : EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data());
    if (key_iv_ok != 1) {
        throw std::runtime_error("failed to set AES-256-GCM key and nonce");
    }

    return ctx;
}

}  // namespace

std::array<std::uint8_t, kHmacSha512Length> hmac_sha512(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message) {
    validate_int_bounded(key.size(), "HMAC-SHA512 key");
    validate_int_bounded(message.size(), "HMAC-SHA512 message");

    std::array<std::uint8_t, kHmacSha512Length> digest{};
    std::size_t digest_len = 0;

    if (EVP_Q_mac(
            nullptr,
            "HMAC",
            nullptr,
            "SHA512",
            nullptr,
            non_null_bytes(key),
            key.size(),
            non_null_bytes(message),
            message.size(),
            digest.data(),
            digest.size(),
            &digest_len) == nullptr) {
        OPENSSL_cleanse(digest.data(), digest.size());
        throw std::runtime_error("EVP_Q_mac(HMAC-SHA512) failed");
    }

    if (digest_len != kHmacSha512Length) {
        OPENSSL_cleanse(digest.data(), digest.size());
        throw std::runtime_error("unexpected HMAC-SHA512 digest length");
    }

    return digest;
}

std::vector<std::uint8_t> prf_plus_sha512(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> seed,
    std::size_t output_length) {
    validate_int_bounded(key.size(), "prf+ key");
    if (output_length > kMaxPrfPlusBlocks * kHmacSha512Length) {
        throw std::invalid_argument("prf+ output_length exceeds maximum (255 * 64)");
    }
    if (seed.size() > static_cast<std::size_t>(kIntMax) - kHmacSha512Length - 1) {
        throw std::invalid_argument("prf+ seed length exceeds maximum");
    }

    if (output_length == 0) {
        return {};
    }

    std::vector<std::uint8_t> out;
    out.reserve(output_length);

    std::array<std::uint8_t, kHmacSha512Length> prev_block{};
    ScopedWipe wipe_prev(prev_block);

    std::array<std::uint8_t, kHmacSha512Length> mac_block{};
    ScopedWipe wipe_mac(mac_block);

    std::vector<std::uint8_t> round_input;
    round_input.reserve(kHmacSha512Length + seed.size() + 1);
    ScopedWipe wipe_input(round_input);

    for (std::size_t counter = 1; counter <= kMaxPrfPlusBlocks && out.size() < output_length; ++counter) {
        round_input.clear();
        if (counter > 1) {
            round_input.insert(round_input.end(), prev_block.begin(), prev_block.end());
        }
        round_input.insert(round_input.end(), seed.begin(), seed.end());
        round_input.push_back(static_cast<std::uint8_t>(counter));

        mac_block = hmac_sha512(key, round_input);
        prev_block = mac_block;

        const std::size_t remaining = output_length - out.size();
        const std::size_t take = std::min(remaining, kHmacSha512Length);
        out.insert(out.end(), mac_block.begin(), mac_block.begin() + static_cast<std::ptrdiff_t>(take));

        if (counter == kMaxPrfPlusBlocks && out.size() < output_length) {
            OPENSSL_cleanse(out.data(), out.size());
            throw std::invalid_argument("prf+ counter exhausted before reaching output_length");
        }
    }

    return out;
}

std::vector<std::uint8_t> pbkdf2_hmac_sha256(
    std::span<const std::uint8_t> password,
    std::span<const std::uint8_t> salt,
    std::uint32_t iterations,
    std::size_t output_length) {
    if (iterations == 0 || iterations > static_cast<std::uint32_t>(kIntMax)) {
        throw std::invalid_argument("PBKDF2 iterations out of range [1, INT_MAX]");
    }
    validate_int_bounded(password.size(), "PBKDF2 password");
    validate_int_bounded(salt.size(), "PBKDF2 salt");
    if (output_length == 0 || output_length > static_cast<std::size_t>(kIntMax)) {
        throw std::invalid_argument("PBKDF2 output_length out of range [1, INT_MAX]");
    }

    std::vector<std::uint8_t> derived(output_length);
    const char* pw_ptr = reinterpret_cast<const char*>(non_null_bytes(password));
    const unsigned char* salt_ptr = non_null_bytes(salt);

    if (PKCS5_PBKDF2_HMAC(
            pw_ptr,
            static_cast<int>(password.size()),
            salt_ptr,
            static_cast<int>(salt.size()),
            static_cast<int>(iterations),
            EVP_sha256(),
            static_cast<int>(output_length),
            derived.data()) != 1) {
        OPENSSL_cleanse(derived.data(), derived.size());
        throw std::runtime_error("PKCS5_PBKDF2_HMAC(SHA256) failed");
    }

    return derived;
}

std::optional<PinDerivation> derive_watch_pin_material(
    std::span<const std::uint8_t> pin_ascii,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t, kSetupBindingLength> setup_binding) {
    if (pin_ascii.size() != kWatchPinDigits) {
        return std::nullopt;
    }
    if (salt.size() < kMinWatchSaltLength || salt.size() > kMaxWatchSaltLength) {
        return std::nullopt;
    }

    std::uint32_t numeric = 0;
    ScopedScalarWipe wipe_numeric(&numeric, sizeof(numeric));

    for (const std::uint8_t ch : pin_ascii) {
        if (ch < std::uint8_t{'0'} || ch > std::uint8_t{'9'}) {
            return std::nullopt;
        }
        numeric = numeric * 10u + static_cast<std::uint32_t>(ch - std::uint8_t{'0'});
    }

    std::array<std::uint8_t, 4> authentication{
        static_cast<std::uint8_t>((numeric >> 24) & 0xffu),
        static_cast<std::uint8_t>((numeric >> 16) & 0xffu),
        static_cast<std::uint8_t>((numeric >> 8) & 0xffu),
        static_cast<std::uint8_t>(numeric & 0xffu),
    };
    ScopedWipe wipe_auth(authentication);

    std::vector<std::uint8_t> key = pbkdf2_hmac_sha256(
        authentication, salt, static_cast<std::uint32_t>(kWatchPinIterations), kPinKeyLength);
    ScopedWipe wipe_key(key);

    PinDerivation result{};
    ScopedWipe wipe_seed(result.spake2_seed);
    ScopedWipe wipe_ppk(result.ppk);

    std::copy_n(key.begin(), kPinKeyLength, result.spake2_seed.begin());
    std::copy(setup_binding.begin(), setup_binding.end(), result.spake2_seed.begin() + kPinKeyLength);

    std::array<std::uint8_t, kHmacSha512Length> prk = hmac_sha512(salt, result.spake2_seed);
    ScopedWipe wipe_prk(prk);

    std::array<std::uint8_t, kWatchPpkInfo.size() + 1> expand_input{};
    ScopedWipe wipe_expand(expand_input);
    std::transform(kWatchPpkInfo.begin(), kWatchPpkInfo.end(), expand_input.begin(), [](char c) {
        return static_cast<std::uint8_t>(c);
    });
    expand_input.back() = 0x01;

    result.ppk = hmac_sha512(prk, expand_input);

    std::optional<PinDerivation> output(result);
    return output;
}

std::array<std::uint8_t, kX448SharedSecretLength> x448_shared_secret(
    std::span<const std::uint8_t, kX448PublicKeyLength> private_key,
    std::span<const std::uint8_t, kX448PublicKeyLength> peer_public_key) {
    UniqueEvpPkey priv(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X448, nullptr, private_key.data(), private_key.size()));
    if (!priv) {
        throw std::runtime_error("failed to import X448 private key");
    }

    UniqueEvpPkey peer(EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X448, nullptr, peer_public_key.data(), peer_public_key.size()));
    if (!peer) {
        throw std::runtime_error("failed to import X448 peer public key");
    }

    UniqueEvpPkeyCtx ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) != 1) {
        throw std::runtime_error("failed to initialize X448 key derivation");
    }

    std::array<std::uint8_t, kX448SharedSecretLength> secret{};
    std::size_t secret_len = secret.size();
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &secret_len) != 1 || secret_len != kX448SharedSecretLength) {
        OPENSSL_cleanse(secret.data(), secret.size());
        throw std::runtime_error("X448 key derivation failed");
    }

    std::uint8_t nonzero_acc = 0;
    for (const std::uint8_t b : secret) {
        nonzero_acc |= b;
    }
    if (nonzero_acc == 0) {
        OPENSSL_cleanse(secret.data(), secret.size());
        throw std::runtime_error("X448 derived all-zero shared secret");
    }

    return secret;
}

Aes256GcmCiphertext encrypt_aes_256_gcm(
    std::span<const std::uint8_t, kAes256KeyLength> key,
    std::span<const std::uint8_t, kAesGcmNonceLength> nonce,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad) {
    validate_int_bounded(plaintext.size(), "AES-256-GCM plaintext");
    validate_int_bounded(aad.size(), "AES-256-GCM aad");

    UniqueEvpCipherCtx ctx = init_aes_256_gcm(true, key, nonce);

    if (!aad.empty()) {
        int aad_len = 0;
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &aad_len, aad.data(), static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("AES-256-GCM AAD processing failed");
        }
    }

    Aes256GcmCiphertext sealed;
    sealed.ciphertext.resize(plaintext.size());

    int total_len = 0;
    if (!plaintext.empty()) {
        int out_len = 0;
        if (EVP_EncryptUpdate(
                ctx.get(),
                sealed.ciphertext.data(),
                &out_len,
                plaintext.data(),
                static_cast<int>(plaintext.size())) != 1) {
            throw std::runtime_error("AES-256-GCM encryption failed");
        }
        total_len += out_len;
    }

    int final_len = 0;
    std::uint8_t dummy_tail = 0;
    std::uint8_t* tail_ptr = sealed.ciphertext.empty() ? &dummy_tail : sealed.ciphertext.data() + total_len;
    if (EVP_EncryptFinal_ex(ctx.get(), tail_ptr, &final_len) != 1) {
        throw std::runtime_error("AES-256-GCM finalization failed");
    }
    total_len += final_len;
    sealed.ciphertext.resize(static_cast<std::size_t>(total_len));

    if (EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kAesGcmTagLength), sealed.tag.data()) != 1) {
        throw std::runtime_error("AES-256-GCM tag retrieval failed");
    }

    return sealed;
}

std::optional<std::vector<std::uint8_t>> decrypt_aes_256_gcm(
    std::span<const std::uint8_t, kAes256KeyLength> key,
    std::span<const std::uint8_t, kAesGcmNonceLength> nonce,
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t, kAesGcmTagLength> tag,
    std::span<const std::uint8_t> aad) {
    validate_int_bounded(ciphertext.size(), "AES-256-GCM ciphertext");
    validate_int_bounded(aad.size(), "AES-256-GCM aad");

    UniqueEvpCipherCtx ctx = init_aes_256_gcm(false, key, nonce);

    if (!aad.empty()) {
        int aad_len = 0;
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &aad_len, aad.data(), static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("AES-256-GCM AAD processing failed");
        }
    }

    std::vector<std::uint8_t> plaintext(ciphertext.size());
    ScopedWipe wipe_plaintext(plaintext);

    int total_len = 0;
    if (!ciphertext.empty()) {
        int out_len = 0;
        if (EVP_DecryptUpdate(
                ctx.get(),
                plaintext.data(),
                &out_len,
                ciphertext.data(),
                static_cast<int>(ciphertext.size())) != 1) {
            throw std::runtime_error("AES-256-GCM decryption failed");
        }
        total_len += out_len;
    }

    std::array<std::uint8_t, kAesGcmTagLength> tag_copy{};
    std::copy(tag.begin(), tag.end(), tag_copy.begin());
    if (EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kAesGcmTagLength), tag_copy.data()) != 1) {
        throw std::runtime_error("AES-256-GCM tag setup failed");
    }

    int final_len = 0;
    std::uint8_t dummy_tail = 0;
    std::uint8_t* tail_ptr = plaintext.empty() ? &dummy_tail : plaintext.data() + total_len;
    if (EVP_DecryptFinal_ex(ctx.get(), tail_ptr, &final_len) <= 0) {
        return std::nullopt;
    }

    total_len += final_len;
    plaintext.resize(static_cast<std::size_t>(total_len));

    wipe_plaintext.release();
    return plaintext;
}

}  // namespace aw
