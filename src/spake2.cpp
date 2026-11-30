#include "aw/spake2.hpp"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxFieldLength = 4096;
constexpr std::size_t kSha256Length = 32;
constexpr std::size_t kLegacyWideScalarLength = 40;
constexpr std::size_t kCompressedPointLength = 33;

constexpr std::string_view kLegacyScalarInfo = "SPAKE2+ Authentication for IKEv2";
constexpr std::string_view kConfirmationKeysInfo = "ConfirmationKeys";
constexpr std::string_view kSharedKeyInfo = "SharedKey";

constexpr std::array<std::uint8_t, kCompressedPointLength> kGeneratorMCompressed{
    0x02, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d,
    0xd7, 0x24, 0x25, 0x79, 0xf2, 0x99, 0x3b, 0x64, 0xe1, 0x6e, 0xf3,
    0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1, 0x2f};

constexpr std::array<std::uint8_t, kCompressedPointLength> kGeneratorNCompressed{
    0x03, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d,
    0x99, 0x7f, 0x38, 0xc3, 0x77, 0x07, 0x19, 0xc6, 0x29, 0xd7, 0x01,
    0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b, 0x49};

struct EcGroupDeleter {
    void operator()(EC_GROUP* g) const noexcept { EC_GROUP_free(g); }
};

struct EcPointDeleter {
    void operator()(EC_POINT* p) const noexcept { EC_POINT_clear_free(p); }
};

struct BnCtxDeleter {
    void operator()(BN_CTX* c) const noexcept { BN_CTX_free(c); }
};

struct BnClearDeleter {
    void operator()(BIGNUM* b) const noexcept { BN_clear_free(b); }
};

using UniqueEcGroup = std::unique_ptr<EC_GROUP, EcGroupDeleter>;
using UniqueEcPoint = std::unique_ptr<EC_POINT, EcPointDeleter>;
using UniqueBnCtx = std::unique_ptr<BN_CTX, BnCtxDeleter>;
using UniqueBignum = std::unique_ptr<BIGNUM, BnClearDeleter>;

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

const std::uint8_t* non_null_bytes(std::span<const std::uint8_t> data) noexcept {
    static constexpr std::uint8_t kEmptySentinel = 0;
    return data.empty() ? &kEmptySentinel : data.data();
}

void validate_field_length(std::span<const std::uint8_t> field, const char* name) {
    if (field.size() > kMaxFieldLength) {
        throw std::invalid_argument(std::string(name) + " exceeds maximum length (4096)");
    }
}

std::array<std::uint8_t, kSha256Length> sha256_digest(std::span<const std::uint8_t> data) {
    std::array<std::uint8_t, kSha256Length> digest{};
    unsigned int out_len = 0;
    if (EVP_Digest(non_null_bytes(data), data.size(), digest.data(), &out_len, EVP_sha256(), nullptr) != 1 ||
        out_len != kSha256Length) {
        OPENSSL_cleanse(digest.data(), digest.size());
        throw std::runtime_error("SHA-256 digest failed");
    }
    return digest;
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

std::vector<std::uint8_t> hkdf_sha256(
    std::span<const std::uint8_t> ikm,
    std::span<const std::uint8_t> salt,
    std::string_view info,
    std::size_t output_length) {
    std::array<std::uint8_t, kSha256Length> zero_salt{};
    const std::span<const std::uint8_t> effective_salt =
        salt.empty() ? std::span<const std::uint8_t>(zero_salt) : salt;

    std::array<std::uint8_t, kSha256Length> prk = hmac_sha256(effective_salt, ikm);
    ScopedWipe wipe_prk(prk);

    std::vector<std::uint8_t> okm;
    okm.reserve(output_length);
    ScopedWipe wipe_okm(okm);

    std::array<std::uint8_t, kSha256Length> prev{};
    ScopedWipe wipe_prev(prev);

    std::vector<std::uint8_t> expand_buf;
    expand_buf.reserve(kSha256Length + info.size() + 1);
    ScopedWipe wipe_expand(expand_buf);

    for (std::size_t counter = 1; okm.size() < output_length; ++counter) {
        if (counter > 255) {
            throw std::invalid_argument("HKDF-SHA256 output length too large");
        }
        expand_buf.clear();
        if (counter > 1) {
            expand_buf.insert(expand_buf.end(), prev.begin(), prev.end());
        }
        expand_buf.insert(
            expand_buf.end(),
            reinterpret_cast<const std::uint8_t*>(info.data()),
            reinterpret_cast<const std::uint8_t*>(info.data()) + info.size());
        expand_buf.push_back(static_cast<std::uint8_t>(counter));

        prev = hmac_sha256(prk, expand_buf);
        const std::size_t take = std::min(output_length - okm.size(), kSha256Length);
        okm.insert(okm.end(), prev.begin(), prev.begin() + static_cast<std::ptrdiff_t>(take));
    }

    wipe_okm.release();
    return okm;
}

UniqueEcGroup make_p256_group() {
    UniqueEcGroup group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    if (!group) {
        throw std::runtime_error("failed to create P-256 EC_GROUP");
    }
    return group;
}

UniqueBnCtx make_secure_bn_ctx() {
    UniqueBnCtx ctx(BN_CTX_secure_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate secure BN_CTX");
    }
    return ctx;
}

UniqueBignum make_secure_bn() {
    UniqueBignum bn(BN_secure_new());
    if (!bn) {
        throw std::runtime_error("failed to allocate secure BIGNUM");
    }
    BN_set_flags(bn.get(), BN_FLG_CONSTTIME);
    return bn;
}

UniqueBignum get_p256_order(const EC_GROUP* group, BN_CTX* ctx) {
    UniqueBignum order = make_secure_bn();
    if (EC_GROUP_get_order(group, order.get(), ctx) != 1) {
        throw std::runtime_error("failed to get P-256 group order");
    }
    return order;
}

UniqueBignum decode_nonzero_scalar(
    std::span<const std::uint8_t, kSpakeScalarLength> bytes,
    const BIGNUM* order) {
    UniqueBignum scalar = make_secure_bn();
    if (BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), scalar.get()) == nullptr) {
        throw std::runtime_error("failed to decode P-256 scalar");
    }
    BN_set_flags(scalar.get(), BN_FLG_CONSTTIME);
    if (BN_is_zero(scalar.get()) || BN_cmp(scalar.get(), order) >= 0) {
        throw std::invalid_argument("P-256 scalar must be in [1, n - 1]");
    }
    return scalar;
}

SpakeScalar random_nonzero_scalar(const EC_GROUP* group, BN_CTX* ctx) {
    UniqueBignum order = get_p256_order(group, ctx);
    UniqueBignum order_minus_1 = make_secure_bn();
    if (BN_sub(order_minus_1.get(), order.get(), BN_value_one()) != 1) {
        throw std::runtime_error("failed to compute P-256 order - 1");
    }

    UniqueBignum r = make_secure_bn();
    if (BN_priv_rand_range(r.get(), order_minus_1.get()) != 1 ||
        BN_add(r.get(), r.get(), BN_value_one()) != 1) {
        throw std::runtime_error("failed to generate random P-256 scalar");
    }

    SpakeScalar out{};
    if (BN_bn2binpad(r.get(), out.data(), static_cast<int>(out.size())) != static_cast<int>(out.size())) {
        OPENSSL_cleanse(out.data(), out.size());
        throw std::runtime_error("failed to serialize random P-256 scalar");
    }
    return out;
}

UniqueEcPoint decode_generator_point(
    const EC_GROUP* group,
    BN_CTX* ctx,
    std::span<const std::uint8_t, kCompressedPointLength> compressed,
    SpakePoint& uncompressed_out) {
    UniqueEcPoint pt(EC_POINT_new(group));
    if (!pt) {
        throw std::runtime_error("failed to allocate EC_POINT");
    }
    if (EC_POINT_oct2point(group, pt.get(), compressed.data(), compressed.size(), ctx) != 1 ||
        EC_POINT_is_at_infinity(group, pt.get()) == 1 ||
        EC_POINT_is_on_curve(group, pt.get(), ctx) != 1) {
        throw std::runtime_error("failed to decode standard SPAKE2+ generator");
    }
    if (EC_POINT_point2oct(
            group, pt.get(), POINT_CONVERSION_UNCOMPRESSED, uncompressed_out.data(),
            uncompressed_out.size(), ctx) != uncompressed_out.size()) {
        throw std::runtime_error("failed to serialize standard SPAKE2+ generator");
    }
    return pt;
}

UniqueEcPoint decode_uncompressed_peer_point(
    const EC_GROUP* group,
    BN_CTX* ctx,
    std::span<const std::uint8_t> bytes) {
    if (bytes.size() != kSpakePointLength || bytes[0] != 0x04) {
        throw std::invalid_argument("peer share must be a 65-byte uncompressed P-256 point");
    }
    UniqueEcPoint pt(EC_POINT_new(group));
    if (!pt) {
        throw std::runtime_error("failed to allocate EC_POINT");
    }
    if (EC_POINT_oct2point(group, pt.get(), bytes.data(), bytes.size(), ctx) != 1 ||
        EC_POINT_is_at_infinity(group, pt.get()) == 1 ||
        EC_POINT_is_on_curve(group, pt.get(), ctx) != 1) {
        throw std::invalid_argument("peer share is not a valid non-infinity P-256 point");
    }
    return pt;
}

SpakePoint encode_uncompressed_point(const EC_GROUP* group, BN_CTX* ctx, const EC_POINT* pt) {
    if (EC_POINT_is_at_infinity(group, pt) == 1) {
        throw std::invalid_argument("SPAKE2+ point evaluated to infinity");
    }
    SpakePoint out{};
    if (EC_POINT_point2oct(
            group, pt, POINT_CONVERSION_UNCOMPRESSED, out.data(), out.size(), ctx) != out.size()) {
        OPENSSL_cleanse(out.data(), out.size());
        throw std::runtime_error("failed to encode P-256 point");
    }
    return out;
}

void append_tt_item(std::vector<std::uint8_t>& tt, std::span<const std::uint8_t> item) {
    const std::uint64_t len = static_cast<std::uint64_t>(item.size());
    for (unsigned shift = 0; shift < 64; shift += 8) {
        tt.push_back(static_cast<std::uint8_t>((len >> shift) & 0xffu));
    }
    tt.insert(tt.end(), item.begin(), item.end());
}

enum class SpakeRole {
    Prover,
    Verifier,
};

struct SpakeSession {
    SpakeRole role;
    std::vector<std::uint8_t> context;
    std::vector<std::uint8_t> initiator_id;
    std::vector<std::uint8_t> responder_id;

    SpakeScalar w0{};
    SpakeScalar w1{};
    SpakeScalar ephemeral{};
    SpakePoint local_share{};
    SpakePoint point_m{};
    SpakePoint point_n{};

    SpakeKey expected_mac{};
    SpakeKey shared_key{};
    bool processed = false;
    bool consumed = false;

    explicit SpakeSession(SpakeRole r) noexcept : role(r) {}

    ~SpakeSession() { wipe_all(); }

    void wipe_secrets() noexcept {
        OPENSSL_cleanse(w0.data(), w0.size());
        OPENSSL_cleanse(w1.data(), w1.size());
        OPENSSL_cleanse(ephemeral.data(), ephemeral.size());
    }

    void wipe_all() noexcept {
        wipe_secrets();
        OPENSSL_cleanse(expected_mac.data(), expected_mac.size());
        OPENSSL_cleanse(shared_key.data(), shared_key.size());
        OPENSSL_cleanse(local_share.data(), local_share.size());
        if (!context.empty()) {
            OPENSSL_cleanse(context.data(), context.size());
        }
        if (!initiator_id.empty()) {
            OPENSSL_cleanse(initiator_id.data(), initiator_id.size());
        }
        if (!responder_id.empty()) {
            OPENSSL_cleanse(responder_id.data(), responder_id.size());
        }
    }

    void consume() noexcept {
        wipe_all();
        processed = false;
        consumed = true;
    }

    void initialize(
        std::span<const std::uint8_t, kSpakeScalarLength> in_w0,
        std::span<const std::uint8_t, kSpakeScalarLength> in_w1,
        std::span<const std::uint8_t, kSpakeScalarLength> in_ephemeral,
        std::span<const std::uint8_t> in_context,
        std::span<const std::uint8_t> in_initiator_id,
        std::span<const std::uint8_t> in_responder_id) {
        validate_field_length(in_context, "context");
        validate_field_length(in_initiator_id, "initiator_id");
        validate_field_length(in_responder_id, "responder_id");

        UniqueEcGroup group = make_p256_group();
        UniqueBnCtx ctx = make_secure_bn_ctx();
        UniqueBignum order = get_p256_order(group.get(), ctx.get());

        UniqueBignum bn_w0 = decode_nonzero_scalar(in_w0, order.get());
        UniqueBignum bn_w1 = decode_nonzero_scalar(in_w1, order.get());
        (void)bn_w1;
        UniqueBignum bn_eph = decode_nonzero_scalar(in_ephemeral, order.get());

        UniqueEcPoint pt_m = decode_generator_point(group.get(), ctx.get(), kGeneratorMCompressed, point_m);
        UniqueEcPoint pt_n = decode_generator_point(group.get(), ctx.get(), kGeneratorNCompressed, point_n);

        UniqueEcPoint share_pt(EC_POINT_new(group.get()));
        if (!share_pt) {
            throw std::runtime_error("failed to allocate share EC_POINT");
        }

        const EC_POINT* blinding_gen = (role == SpakeRole::Prover) ? pt_m.get() : pt_n.get();
        if (EC_POINT_mul(group.get(), share_pt.get(), bn_eph.get(), blinding_gen, bn_w0.get(), ctx.get()) != 1) {
            throw std::runtime_error("failed to compute SPAKE2+ local share");
        }

        local_share = encode_uncompressed_point(group.get(), ctx.get(), share_pt.get());

        std::copy(in_w0.begin(), in_w0.end(), w0.begin());
        std::copy(in_w1.begin(), in_w1.end(), w1.begin());
        std::copy(in_ephemeral.begin(), in_ephemeral.end(), ephemeral.begin());
        context.assign(in_context.begin(), in_context.end());
        initiator_id.assign(in_initiator_id.begin(), in_initiator_id.end());
        responder_id.assign(in_responder_id.begin(), in_responder_id.end());
    }

    SpakePoint get_share() const {
        if (consumed) {
            throw std::logic_error("SPAKE2+ instance has been consumed");
        }
        return local_share;
    }

    SpakeKey process_peer_share(std::span<const std::uint8_t> peer_share) {
        if (consumed) {
            throw std::logic_error("SPAKE2+ instance has been consumed");
        }
        if (processed) {
            consume();
            throw std::logic_error("SPAKE2+ peer share already processed");
        }

        try {
            UniqueEcGroup group = make_p256_group();
            UniqueBnCtx ctx = make_secure_bn_ctx();
            UniqueBignum order = get_p256_order(group.get(), ctx.get());

            UniqueEcPoint peer_pt = decode_uncompressed_peer_point(group.get(), ctx.get(), peer_share);

            UniqueBignum bn_w0 = decode_nonzero_scalar(w0, order.get());
            UniqueBignum bn_w1 = decode_nonzero_scalar(w1, order.get());
            UniqueBignum bn_eph = decode_nonzero_scalar(ephemeral, order.get());

            SpakePoint dummy_m{};
            SpakePoint dummy_n{};
            UniqueEcPoint pt_m = decode_generator_point(group.get(), ctx.get(), kGeneratorMCompressed, dummy_m);
            UniqueEcPoint pt_n = decode_generator_point(group.get(), ctx.get(), kGeneratorNCompressed, dummy_n);

            UniqueEcPoint unblind_term(EC_POINT_new(group.get()));
            UniqueEcPoint adjusted(EC_POINT_new(group.get()));
            UniqueEcPoint pt_z(EC_POINT_new(group.get()));
            UniqueEcPoint pt_v(EC_POINT_new(group.get()));
            if (!unblind_term || !adjusted || !pt_z || !pt_v) {
                throw std::runtime_error("failed to allocate SPAKE2+ working EC_POINT");
            }

            const EC_POINT* peer_blinding_gen = (role == SpakeRole::Prover) ? pt_n.get() : pt_m.get();
            if (EC_POINT_mul(group.get(), unblind_term.get(), nullptr, peer_blinding_gen, bn_w0.get(), ctx.get()) != 1 ||
                EC_POINT_invert(group.get(), unblind_term.get(), ctx.get()) != 1 ||
                EC_POINT_add(group.get(), adjusted.get(), peer_pt.get(), unblind_term.get(), ctx.get()) != 1) {
                throw std::runtime_error("failed to unblind peer SPAKE2+ share");
            }

            if (EC_POINT_is_at_infinity(group.get(), adjusted.get()) == 1) {
                throw std::invalid_argument("unblinded peer SPAKE2+ share is point at infinity");
            }

            if (EC_POINT_mul(group.get(), pt_z.get(), nullptr, adjusted.get(), bn_eph.get(), ctx.get()) != 1) {
                throw std::runtime_error("failed to compute SPAKE2+ Z point");
            }

            if (role == SpakeRole::Prover) {
                if (EC_POINT_mul(group.get(), pt_v.get(), nullptr, adjusted.get(), bn_w1.get(), ctx.get()) != 1) {
                    throw std::runtime_error("failed to compute SPAKE2+ V point");
                }
            } else {
                UniqueEcPoint w1_g(EC_POINT_new(group.get()));
                if (!w1_g ||
                    EC_POINT_mul(group.get(), w1_g.get(), bn_w1.get(), nullptr, nullptr, ctx.get()) != 1 ||
                    EC_POINT_mul(group.get(), pt_v.get(), nullptr, w1_g.get(), bn_eph.get(), ctx.get()) != 1) {
                    throw std::runtime_error("failed to compute SPAKE2+ V point");
                }
            }

            SpakePoint z_bytes = encode_uncompressed_point(group.get(), ctx.get(), pt_z.get());
            ScopedWipe wipe_z(z_bytes);
            SpakePoint v_bytes = encode_uncompressed_point(group.get(), ctx.get(), pt_v.get());
            ScopedWipe wipe_v(v_bytes);

            const std::span<const std::uint8_t> share_x =
                (role == SpakeRole::Prover) ? std::span<const std::uint8_t>(local_share) : peer_share;
            const std::span<const std::uint8_t> share_y =
                (role == SpakeRole::Prover) ? peer_share : std::span<const std::uint8_t>(local_share);

            std::vector<std::uint8_t> tt;
            tt.reserve(10 * 8 + context.size() + initiator_id.size() + responder_id.size() + 6 * kSpakePointLength + kSpakeScalarLength);
            ScopedWipe wipe_tt(tt);

            append_tt_item(tt, context);
            append_tt_item(tt, initiator_id);
            append_tt_item(tt, responder_id);
            append_tt_item(tt, point_m);
            append_tt_item(tt, point_n);
            append_tt_item(tt, share_x);
            append_tt_item(tt, share_y);
            append_tt_item(tt, z_bytes);
            append_tt_item(tt, v_bytes);
            append_tt_item(tt, w0);

            std::array<std::uint8_t, kSha256Length> k_main = sha256_digest(tt);
            ScopedWipe wipe_k_main(k_main);

            std::vector<std::uint8_t> confirmations = hkdf_sha256(k_main, {}, kConfirmationKeysInfo, 64);
            ScopedWipe wipe_confirmations(confirmations);

            std::vector<std::uint8_t> derived_shared = hkdf_sha256(k_main, {}, kSharedKeyInfo, kSpakeKeyLength);
            ScopedWipe wipe_derived_shared(derived_shared);

            const std::span<const std::uint8_t> k_confirm_p(confirmations.data(), kSha256Length);
            const std::span<const std::uint8_t> k_confirm_v(confirmations.data() + kSha256Length, kSha256Length);

            SpakeKey outgoing{};
            if (role == SpakeRole::Prover) {
                expected_mac = hmac_sha256(k_confirm_v, share_x);
                outgoing = hmac_sha256(k_confirm_p, share_y);
            } else {
                expected_mac = hmac_sha256(k_confirm_p, share_y);
                outgoing = hmac_sha256(k_confirm_v, share_x);
            }

            std::copy_n(derived_shared.begin(), kSpakeKeyLength, shared_key.begin());
            wipe_secrets();
            processed = true;
            return outgoing;
        } catch (...) {
            consume();
            throw;
        }
    }

    SpakeKey finish(std::span<const std::uint8_t> peer_confirmation) {
        if (consumed) {
            throw std::logic_error("SPAKE2+ instance has been consumed");
        }

        struct ConsumeGuard {
            SpakeSession* session;
            ~ConsumeGuard() { session->consume(); }
        } guard{this};

        if (!processed) {
            throw std::invalid_argument("SPAKE2+ finish called before process_peer_share");
        }
        if (peer_confirmation.size() != kSpakeKeyLength) {
            throw std::invalid_argument("SPAKE2+ peer confirmation must be 32 bytes");
        }
        if (CRYPTO_memcmp(peer_confirmation.data(), expected_mac.data(), kSpakeKeyLength) != 0) {
            throw std::invalid_argument("SPAKE2+ peer confirmation verification failed");
        }

        SpakeKey out = shared_key;
        return out;
    }
};

template <SpakeRole Role>
std::unique_ptr<SpakeSession> create_random_session(
    std::span<const std::uint8_t> seed,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> context,
    std::span<const std::uint8_t> initiator_id,
    std::span<const std::uint8_t> responder_id) {
    validate_field_length(context, "context");
    validate_field_length(initiator_id, "initiator_id");
    validate_field_length(responder_id, "responder_id");

    auto [w0, w1] = derive_spake_legacy_scalars(seed, salt);
    ScopedWipe wipe_w0(w0);
    ScopedWipe wipe_w1(w1);

    UniqueEcGroup group = make_p256_group();
    UniqueBnCtx ctx = make_secure_bn_ctx();
    SpakeScalar eph = random_nonzero_scalar(group.get(), ctx.get());
    ScopedWipe wipe_eph(eph);

    auto session = std::make_unique<SpakeSession>(Role);
    session->initialize(w0, w1, eph, context, initiator_id, responder_id);
    return session;
}

template <SpakeRole Role>
std::unique_ptr<SpakeSession> create_test_session(
    std::span<const std::uint8_t, kSpakeScalarLength> w0,
    std::span<const std::uint8_t, kSpakeScalarLength> w1,
    std::span<const std::uint8_t, kSpakeScalarLength> ephemeral,
    std::span<const std::uint8_t> context,
    std::span<const std::uint8_t> initiator_id,
    std::span<const std::uint8_t> responder_id) {
    auto session = std::make_unique<SpakeSession>(Role);
    session->initialize(w0, w1, ephemeral, context, initiator_id, responder_id);
    return session;
}

}  // namespace

std::pair<SpakeScalar, SpakeScalar> derive_spake_legacy_scalars(
    std::span<const std::uint8_t> seed,
    std::span<const std::uint8_t> salt) {
    validate_field_length(seed, "seed");
    validate_field_length(salt, "salt");

    std::vector<std::uint8_t> expanded =
        hkdf_sha256(seed, salt, kLegacyScalarInfo, 2 * kLegacyWideScalarLength);
    ScopedWipe wipe_expanded(expanded);

    UniqueEcGroup group = make_p256_group();
    UniqueBnCtx ctx = make_secure_bn_ctx();
    UniqueBignum order = get_p256_order(group.get(), ctx.get());
    UniqueBignum order_minus_1 = make_secure_bn();
    if (BN_sub(order_minus_1.get(), order.get(), BN_value_one()) != 1) {
        throw std::runtime_error("failed to compute P-256 order - 1");
    }
    BN_set_flags(order_minus_1.get(), BN_FLG_CONSTTIME);

    auto reduce_wide = [&](std::span<const std::uint8_t> wide) {
        UniqueBignum raw = make_secure_bn();
        UniqueBignum rem = make_secure_bn();
        if (BN_bin2bn(wide.data(), static_cast<int>(wide.size()), raw.get()) == nullptr) {
            throw std::runtime_error("failed to decode 40-byte scalar seed");
        }
        BN_set_flags(raw.get(), BN_FLG_CONSTTIME);

        if (BN_mod(rem.get(), raw.get(), order_minus_1.get(), ctx.get()) != 1 ||
            BN_add(rem.get(), rem.get(), BN_value_one()) != 1) {
            throw std::runtime_error("failed to reduce scalar mod (n - 1)");
        }

        SpakeScalar out{};
        if (BN_bn2binpad(rem.get(), out.data(), static_cast<int>(out.size())) != static_cast<int>(out.size())) {
            OPENSSL_cleanse(out.data(), out.size());
            throw std::runtime_error("failed to encode reduced P-256 scalar");
        }
        return out;
    };

    SpakeScalar w0 = reduce_wide(std::span<const std::uint8_t>(expanded.data(), kLegacyWideScalarLength));
    ScopedWipe wipe_w0(w0);
    SpakeScalar w1 = reduce_wide(
        std::span<const std::uint8_t>(expanded.data() + kLegacyWideScalarLength, kLegacyWideScalarLength));
    ScopedWipe wipe_w1(w1);

    std::pair<SpakeScalar, SpakeScalar> result{w0, w1};
    return result;
}

struct Spake2Prover::Impl {
    std::unique_ptr<SpakeSession> session;
};

Spake2Prover::Spake2Prover(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
Spake2Prover::~Spake2Prover() = default;
Spake2Prover::Spake2Prover(Spake2Prover&&) noexcept = default;
Spake2Prover& Spake2Prover::operator=(Spake2Prover&&) noexcept = default;

Spake2Prover Spake2Prover::create(
    std::span<const std::uint8_t> seed,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> context,
    std::span<const std::uint8_t> initiator_id,
    std::span<const std::uint8_t> responder_id) {
    auto impl = std::make_unique<Impl>();
    impl->session = create_random_session<SpakeRole::Prover>(seed, salt, context, initiator_id, responder_id);
    return Spake2Prover(std::move(impl));
}

Spake2Prover Spake2Prover::for_test_vectors(
    std::span<const std::uint8_t, kSpakeScalarLength> w0,
    std::span<const std::uint8_t, kSpakeScalarLength> w1,
    std::span<const std::uint8_t, kSpakeScalarLength> ephemeral,
    std::span<const std::uint8_t> context,
    std::span<const std::uint8_t> initiator_id,
    std::span<const std::uint8_t> responder_id) {
    auto impl = std::make_unique<Impl>();
    impl->session = create_test_session<SpakeRole::Prover>(w0, w1, ephemeral, context, initiator_id, responder_id);
    return Spake2Prover(std::move(impl));
}

SpakePoint Spake2Prover::share() const {
    if (!impl_ || !impl_->session) {
        throw std::logic_error("Spake2Prover has been moved from");
    }
    return impl_->session->get_share();
}

SpakeKey Spake2Prover::process_peer_share(std::span<const std::uint8_t> peer_share) {
    if (!impl_ || !impl_->session) {
        throw std::logic_error("Spake2Prover has been moved from");
    }
    return impl_->session->process_peer_share(peer_share);
}

SpakeKey Spake2Prover::finish(std::span<const std::uint8_t> peer_confirmation) {
    if (!impl_ || !impl_->session) {
        throw std::logic_error("Spake2Prover has been moved from");
    }
    return impl_->session->finish(peer_confirmation);
}

struct Spake2Verifier::Impl {
    std::unique_ptr<SpakeSession> session;
};

Spake2Verifier::Spake2Verifier(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
Spake2Verifier::~Spake2Verifier() = default;
Spake2Verifier::Spake2Verifier(Spake2Verifier&&) noexcept = default;
Spake2Verifier& Spake2Verifier::operator=(Spake2Verifier&&) noexcept = default;

Spake2Verifier Spake2Verifier::create(
    std::span<const std::uint8_t> seed,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> context,
    std::span<const std::uint8_t> initiator_id,
    std::span<const std::uint8_t> responder_id) {
    auto impl = std::make_unique<Impl>();
    impl->session = create_random_session<SpakeRole::Verifier>(seed, salt, context, initiator_id, responder_id);
    return Spake2Verifier(std::move(impl));
}

Spake2Verifier Spake2Verifier::for_test_vectors(
    std::span<const std::uint8_t, kSpakeScalarLength> w0,
    std::span<const std::uint8_t, kSpakeScalarLength> w1,
    std::span<const std::uint8_t, kSpakeScalarLength> ephemeral,
    std::span<const std::uint8_t> context,
    std::span<const std::uint8_t> initiator_id,
    std::span<const std::uint8_t> responder_id) {
    auto impl = std::make_unique<Impl>();
    impl->session = create_test_session<SpakeRole::Verifier>(w0, w1, ephemeral, context, initiator_id, responder_id);
    return Spake2Verifier(std::move(impl));
}

SpakePoint Spake2Verifier::share() const {
    if (!impl_ || !impl_->session) {
        throw std::logic_error("Spake2Verifier has been moved from");
    }
    return impl_->session->get_share();
}

SpakeKey Spake2Verifier::process_peer_share(std::span<const std::uint8_t> peer_share) {
    if (!impl_ || !impl_->session) {
        throw std::logic_error("Spake2Verifier has been moved from");
    }
    return impl_->session->process_peer_share(peer_share);
}

SpakeKey Spake2Verifier::finish(std::span<const std::uint8_t> peer_confirmation) {
    if (!impl_ || !impl_->session) {
        throw std::logic_error("Spake2Verifier has been moved from");
    }
    return impl_->session->finish(peer_confirmation);
}

}  // namespace aw
