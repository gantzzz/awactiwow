#include "aw/smp_crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>

namespace aw::smp_crypto {
namespace {

struct EvpMacDeleter {
    void operator()(EVP_MAC* mac) const noexcept { EVP_MAC_free(mac); }
};
struct EvpMacCtxDeleter {
    void operator()(EVP_MAC_CTX* ctx) const noexcept { EVP_MAC_CTX_free(ctx); }
};
struct EvpCipherDeleter {
    void operator()(EVP_CIPHER* cipher) const noexcept { EVP_CIPHER_free(cipher); }
};
struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const noexcept { EVP_CIPHER_CTX_free(ctx); }
};

using EvpMacPtr = std::unique_ptr<EVP_MAC, EvpMacDeleter>;
using EvpMacCtxPtr = std::unique_ptr<EVP_MAC_CTX, EvpMacCtxDeleter>;
using EvpCipherPtr = std::unique_ptr<EVP_CIPHER, EvpCipherDeleter>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

template <std::size_t N>
struct CleanseGuard {
    std::array<std::uint8_t, N>& target;
    ~CleanseGuard() { OPENSSL_cleanse(target.data(), target.size()); }
};

void reverse_into(std::span<const std::uint8_t> src, std::span<std::uint8_t> dst) {
    std::reverse_copy(src.begin(), src.end(), dst.begin());
}

[[nodiscard]] std::array<std::uint8_t, aes_value_length> aes_cmac(
    std::span<const std::uint8_t, aes_value_length> key_be,
    std::span<const std::uint8_t> message_be) {
    EvpMacPtr mac(EVP_MAC_fetch(nullptr, "CMAC", nullptr));
    if (!mac) {
        throw std::runtime_error("failed to fetch OpenSSL CMAC");
    }
    EvpMacCtxPtr ctx(EVP_MAC_CTX_new(mac.get()));
    if (!ctx) {
        throw std::runtime_error("failed to allocate OpenSSL CMAC context");
    }

    char cipher_name[] = "AES-128-CBC";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher_name, 0),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_MAC_init(ctx.get(), key_be.data(), key_be.size(), params) != 1 ||
        EVP_MAC_update(ctx.get(), message_be.data(), message_be.size()) != 1) {
        throw std::runtime_error("OpenSSL AES-CMAC init/update failed");
    }

    std::array<std::uint8_t, aes_value_length> out{};
    std::size_t out_len = 0;
    if (EVP_MAC_final(ctx.get(), out.data(), &out_len, out.size()) != 1 ||
        out_len != aes_value_length) {
        OPENSSL_cleanse(out.data(), out.size());
        throw std::runtime_error("OpenSSL AES-CMAC final failed");
    }
    return out;
}

[[nodiscard]] std::array<std::uint8_t, aes_value_length> aes_128_ecb_encrypt(
    std::span<const std::uint8_t, aes_value_length> key_be,
    std::span<const std::uint8_t, aes_value_length> block_be) {
    EvpCipherPtr cipher(EVP_CIPHER_fetch(nullptr, "AES-128-ECB", nullptr));
    if (!cipher) {
        throw std::runtime_error("failed to fetch OpenSSL AES-128-ECB");
    }
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate OpenSSL cipher context");
    }

    if (EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key_be.data(), nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1) {
        throw std::runtime_error("OpenSSL AES-128-ECB init failed");
    }

    std::array<std::uint8_t, aes_value_length> out{};
    int out_len = 0;
    int final_len = 0;
    if (EVP_EncryptUpdate(ctx.get(), out.data(), &out_len, block_be.data(),
                          static_cast<int>(block_be.size())) != 1 ||
        EVP_EncryptFinal_ex(ctx.get(), out.data() + out_len, &final_len) != 1 ||
        static_cast<std::size_t>(out_len + final_len) != aes_value_length) {
        OPENSSL_cleanse(out.data(), out.size());
        throw std::runtime_error("OpenSSL AES-128-ECB encryption failed");
    }
    return out;
}

}  // namespace

std::array<std::uint8_t, aes_value_length> f4(
    std::span<const std::uint8_t, p256_value_length> u_little_endian,
    std::span<const std::uint8_t, p256_value_length> v_little_endian,
    std::span<const std::uint8_t, aes_value_length> x_little_endian,
    std::uint8_t z) {
    std::array<std::uint8_t, aes_value_length> key_be{};
    CleanseGuard<aes_value_length> key_guard{key_be};
    reverse_into(x_little_endian, key_be);

    constexpr std::size_t kMsgLen = p256_value_length + p256_value_length + 1U;
    std::array<std::uint8_t, kMsgLen> msg_be{};
    CleanseGuard<kMsgLen> msg_guard{msg_be};
    reverse_into(u_little_endian, std::span<std::uint8_t>(msg_be).subspan(0, p256_value_length));
    reverse_into(v_little_endian,
                 std::span<std::uint8_t>(msg_be).subspan(p256_value_length, p256_value_length));
    msg_be[kMsgLen - 1U] = z;

    std::array<std::uint8_t, aes_value_length> mac_be = aes_cmac(key_be, msg_be);
    CleanseGuard<aes_value_length> mac_guard{mac_be};

    std::array<std::uint8_t, aes_value_length> out_le{};
    reverse_into(mac_be, out_le);
    return out_le;
}

F5Result f5(
    std::span<const std::uint8_t, p256_value_length> dh_key_little_endian,
    std::span<const std::uint8_t, aes_value_length> n1_little_endian,
    std::span<const std::uint8_t, aes_value_length> n2_little_endian,
    std::span<const std::uint8_t, device_address_length> a1_little_endian,
    std::span<const std::uint8_t, device_address_length> a2_little_endian) {
    static constexpr std::array<std::uint8_t, aes_value_length> kF5SaltBe = {
        0x6CU, 0x88U, 0x83U, 0x91U, 0xAAU, 0xF5U, 0xA5U, 0x38U,
        0x60U, 0x37U, 0x0BU, 0xDBU, 0x5AU, 0x60U, 0x83U, 0xBEU,
    };
    static constexpr std::array<std::uint8_t, 4> kKeyIdBe = {0x62U, 0x74U, 0x6CU, 0x65U};

    std::array<std::uint8_t, p256_value_length> dh_be{};
    CleanseGuard<p256_value_length> dh_guard{dh_be};
    reverse_into(dh_key_little_endian, dh_be);

    std::array<std::uint8_t, aes_value_length> t_be = aes_cmac(kF5SaltBe, dh_be);
    CleanseGuard<aes_value_length> t_guard{t_be};

    constexpr std::size_t kMsgLen = 1U + 4U + aes_value_length + aes_value_length +
                                    device_address_length + device_address_length + 2U;
    std::array<std::uint8_t, kMsgLen> msg_be{};
    CleanseGuard<kMsgLen> msg_guard{msg_be};
    std::span<std::uint8_t> cursor(msg_be);

    msg_be[0] = 0x00U;
    std::copy(kKeyIdBe.begin(), kKeyIdBe.end(), msg_be.begin() + 1);
    reverse_into(n1_little_endian, cursor.subspan(5, aes_value_length));
    reverse_into(n2_little_endian, cursor.subspan(21, aes_value_length));
    reverse_into(a1_little_endian, cursor.subspan(37, device_address_length));
    reverse_into(a2_little_endian, cursor.subspan(44, device_address_length));
    msg_be[51] = 0x01U;
    msg_be[52] = 0x00U;

    std::array<std::uint8_t, aes_value_length> mac_be = aes_cmac(t_be, msg_be);
    CleanseGuard<aes_value_length> mac_guard{mac_be};

    msg_be[0] = 0x01U;
    std::array<std::uint8_t, aes_value_length> ltk_be = aes_cmac(t_be, msg_be);
    CleanseGuard<aes_value_length> ltk_guard{ltk_be};

    F5Result result;
    reverse_into(mac_be, result.mac_key);
    reverse_into(ltk_be, result.ltk);
    return result;
}

std::array<std::uint8_t, aes_value_length> f6(
    std::span<const std::uint8_t, aes_value_length> mac_key_little_endian,
    std::span<const std::uint8_t, aes_value_length> n1_little_endian,
    std::span<const std::uint8_t, aes_value_length> n2_little_endian,
    std::span<const std::uint8_t, aes_value_length> r_little_endian,
    std::span<const std::uint8_t, io_capability_length> io_capability_little_endian,
    std::span<const std::uint8_t, device_address_length> a1_little_endian,
    std::span<const std::uint8_t, device_address_length> a2_little_endian) {
    std::array<std::uint8_t, aes_value_length> key_be{};
    CleanseGuard<aes_value_length> key_guard{key_be};
    reverse_into(mac_key_little_endian, key_be);

    constexpr std::size_t kMsgLen = aes_value_length * 3U + io_capability_length +
                                    device_address_length * 2U;
    std::array<std::uint8_t, kMsgLen> msg_be{};
    CleanseGuard<kMsgLen> msg_guard{msg_be};
    std::span<std::uint8_t> cursor(msg_be);

    reverse_into(n1_little_endian, cursor.subspan(0, aes_value_length));
    reverse_into(n2_little_endian, cursor.subspan(16, aes_value_length));
    reverse_into(r_little_endian, cursor.subspan(32, aes_value_length));
    reverse_into(io_capability_little_endian, cursor.subspan(48, io_capability_length));
    reverse_into(a1_little_endian, cursor.subspan(51, device_address_length));
    reverse_into(a2_little_endian, cursor.subspan(58, device_address_length));

    std::array<std::uint8_t, aes_value_length> out_be = aes_cmac(key_be, msg_be);
    CleanseGuard<aes_value_length> out_guard{out_be};

    std::array<std::uint8_t, aes_value_length> out_le{};
    reverse_into(out_be, out_le);
    return out_le;
}

std::array<std::uint8_t, 3> ah(
    std::span<const std::uint8_t, aes_value_length> irk_little_endian,
    std::span<const std::uint8_t, 3> r_little_endian) {
    std::array<std::uint8_t, aes_value_length> key_be{};
    CleanseGuard<aes_value_length> key_guard{key_be};
    reverse_into(irk_little_endian, key_be);

    std::array<std::uint8_t, aes_value_length> block_be{};
    CleanseGuard<aes_value_length> block_guard{block_be};
    block_be[13] = r_little_endian[2];
    block_be[14] = r_little_endian[1];
    block_be[15] = r_little_endian[0];

    std::array<std::uint8_t, aes_value_length> out_be = aes_128_ecb_encrypt(key_be, block_be);
    CleanseGuard<aes_value_length> out_guard{out_be};

    return {out_be[15], out_be[14], out_be[13]};
}

}  // namespace aw::smp_crypto
