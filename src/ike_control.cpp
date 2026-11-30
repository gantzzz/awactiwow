#include "aw/ike_control.hpp"

#include "aw/crypto.hpp"
#include "aw/framing.hpp"
#include "aw/ike.hpp"
#include "aw/ike_pin.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {

namespace {

constexpr std::size_t kMaxReceipts = 64;
constexpr std::size_t kIkeHeaderLength = 28;
constexpr std::uint8_t kPayloadKe = 34;
constexpr std::uint8_t kPayloadIdi = 35;
constexpr std::uint8_t kPayloadIdr = 36;
constexpr std::uint8_t kPayloadAuth = 39;
constexpr std::uint8_t kPayloadNotify = 41;
constexpr std::uint8_t kExchangeIkeAuth = 35;
constexpr std::uint8_t kExchangeInformational = 37;
constexpr std::uint8_t kExchangeIntermediate = 43;
constexpr std::uint8_t kFlagInitiator = 0x08;
constexpr std::uint8_t kFlagResponse = 0x20;
constexpr std::uint8_t kFlagInitiatorResponse = 0x28;
constexpr std::string_view kControlResponderId =
    "com.apple.networkrelay.companionlink.pairing.control";

struct EvpPkeyDeleter final {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

template <typename Fn>
class ScopeGuard final {
public:
    explicit ScopeGuard(Fn fn) noexcept : fn_(std::move(fn)) {}
    ~ScopeGuard() {
        if (active_) {
            fn_();
        }
    }
    ScopeGuard(const ScopeGuard&) = delete;
    ScopeGuard& operator=(const ScopeGuard&) = delete;
    void release() noexcept { active_ = false; }

private:
    Fn fn_;
    bool active_ = true;
};

template <typename Container>
void cleanse_container(Container& c) noexcept {
    if (!c.empty()) {
        OPENSSL_cleanse(c.data(), c.size());
    }
}

void cleanse_payloads(std::vector<IkePayload>& payloads) noexcept {
    for (auto& p : payloads) {
        cleanse_container(p.body);
    }
}

void fill_random_bytes(std::span<std::uint8_t> out) {
    if (out.empty()) {
        return;
    }
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        throw std::runtime_error("OS CSPRNG unavailable");
    }
}

std::array<std::uint8_t, kX448PublicKeyLength> derive_x448_public_key(
    std::span<const std::uint8_t, kX448PublicKeyLength> private_key) {
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X448, nullptr, private_key.data(), private_key.size()));
    if (!pkey) {
        throw std::runtime_error("failed to import X448 private key");
    }

    std::array<std::uint8_t, kX448PublicKeyLength> public_key{};
    std::size_t pub_len = public_key.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), public_key.data(), &pub_len) != 1 ||
        pub_len != public_key.size()) {
        throw std::runtime_error("failed to derive X448 public key");
    }
    return public_key;
}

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

std::vector<std::vector<std::uint8_t>> frame_packets(
    std::span<const std::vector<std::uint8_t>> packets) {
    std::vector<std::vector<std::uint8_t>> framed;
    framed.reserve(packets.size());
    for (const auto& pkt : packets) {
        framed.push_back(encode_uike_packet(pkt));
    }
    return framed;
}

std::vector<std::uint8_t> encode_mlkem_ke_chain(
    std::span<const std::uint8_t, mlkem::kMlKem1024PublicKeyLength> public_key) {
    std::vector<IkePayload> chain(1);
    chain[0].payload_type = kPayloadKe;
    chain[0].body.reserve(4 + public_key.size());
    chain[0].body.push_back(0x00);
    chain[0].body.push_back(0x25);
    chain[0].body.push_back(0x00);
    chain[0].body.push_back(0x00);
    chain[0].body.insert(chain[0].body.end(), public_key.begin(), public_key.end());
    ScopeGuard wipe_chain([&] { cleanse_payloads(chain); });
    return encode_ike_payload_chain(chain);
}

std::vector<std::uint8_t> build_control_idr_body() {
    std::vector<std::uint8_t> body;
    body.reserve(4 + kControlResponderId.size());
    body.push_back(11);
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);
    body.insert(body.end(), kControlResponderId.begin(), kControlResponderId.end());
    return body;
}

}  // namespace

IkeControlSession::IkeControlSession() = default;

IkeControlSession::~IkeControlSession() {
    cleanse_container(secret_);
    cleanse_container(nonce_);
    cleanse_container(int_i_);
    cleanse_container(int_r_);
    cleanse_container(pin_salt_);
}

std::unique_ptr<IkeControlSession> IkeControlSession::create() {
    std::unique_ptr<IkeControlSession> session(new IkeControlSession());
    fill_random_bytes(session->spi_);
    if (std::all_of(session->spi_.begin(), session->spi_.end(),
                    [](std::uint8_t b) { return b == 0; })) {
        session->spi_[7] = 1;
    }
    fill_random_bytes(session->nonce_);
    fill_random_bytes(session->secret_);

    const auto public_key = derive_x448_public_key(session->secret_);
    session->initial_packet_ =
        encode_watch_sa_init(session->spi_, session->nonce_, public_key, false);
    return session;
}

std::vector<std::uint8_t> IkeControlSession::start() const {
    return encode_uike_packet(initial_packet_);
}

const std::vector<std::uint8_t>& IkeControlSession::pin_salt() const {
    if (pin_salt_.empty()) {
        throw std::invalid_argument("PIN salt is not available");
    }
    return pin_salt_;
}

std::vector<std::vector<std::uint8_t>> IkeControlSession::handle_decoded_packet(
    std::span<const std::uint8_t> packet) {
    return dispatch(packet);
}

std::vector<std::vector<std::uint8_t>> IkeControlSession::receive(
    std::span<const std::uint8_t> bytes) {
    if (bytes.size() > UikeStreamDecoder::kMaxChunkLength) {
        throw std::invalid_argument("control chunk exceeds uIKE limit");
    }

    auto decoded = decoder_.push(bytes);
    std::vector<std::vector<std::uint8_t>> output;

    for (const auto& packet : decoded) {
        const auto fingerprint = sha256_fingerprint(packet);
        const auto it = std::find_if(receipts_.begin(), receipts_.end(),
                                     [&](const auto& entry) { return entry.first == fingerprint; });
        if (it != receipts_.end()) {
            output.insert(output.end(), it->second.begin(), it->second.end());
            continue;
        }

        auto replies = handle_decoded_packet(packet);
        if (receipts_.size() >= kMaxReceipts) {
            throw std::runtime_error("control session retransmission cache full");
        }
        receipts_.emplace_back(fingerprint, replies);
        output.insert(output.end(), std::make_move_iterator(replies.begin()),
                      std::make_move_iterator(replies.end()));
    }

    return output;
}

std::vector<std::vector<std::uint8_t>> IkeControlSession::dispatch(
    std::span<const std::uint8_t> packet) {
    switch (stage_) {
        case IkeControlStage::SaInit:
            return handle_sa_init(packet);
        case IkeControlStage::AdditionalKeyExchange:
            return handle_additional_key_exchange(packet);
        case IkeControlStage::Authentication:
            return handle_authentication(packet);
        case IkeControlStage::SelectingCode:
        case IkeControlStage::PinRequired:
            return handle_pin_challenge(packet);
    }
    throw std::logic_error("invalid control SA stage");
}

std::vector<std::vector<std::uint8_t>> IkeControlSession::handle_sa_init(
    std::span<const std::uint8_t> packet) {
    const auto peer = parse_watch_sa_response(packet, spi_, false);
    auto keys = IkeSaKeys::from_x448(secret_, peer.public_key, spi_, peer.responder_spi, nonce_,
                                     peer.nonce);

    auto kem_opt = mlkem::PrivateKey::generate();
    if (!kem_opt) {
        throw std::runtime_error("ML-KEM-1024 key generation failed");
    }
    auto kem = std::make_unique<mlkem::PrivateKey>(std::move(*kem_opt));

    const auto kem_pub = kem->public_key();
    auto plaintext = encode_mlkem_ke_chain(kem_pub);
    ScopeGuard wipe_plaintext([&] { cleanse_container(plaintext); });

    auto int_i =
        ike_intermediate_auth(spi_, peer.responder_spi, keys->sk_pi(), false, kPayloadKe, plaintext);
    ScopeGuard wipe_int_i([&] { cleanse_container(int_i); });

    auto channel =
        IkeProtectedChannel::create(spi_, peer.responder_spi, keys->sk_ei(), keys->sk_er());
    const auto sealed =
        channel->seal(kExchangeIntermediate, 1, kFlagInitiator, kPayloadKe, plaintext);
    auto framed = frame_packets(sealed);

    peer_packet_.assign(packet.begin(), packet.end());
    peer_ = peer;
    keys_ = std::move(keys);
    kem_ = std::move(kem);
    channel_ = std::move(channel);
    int_i_ = int_i;
    stage_ = IkeControlStage::AdditionalKeyExchange;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkeControlSession::handle_additional_key_exchange(
    std::span<const std::uint8_t> packet) {
    auto part = channel_->receive(packet, kExchangeIntermediate, 1, kFlagResponse);
    if (!part) {
        return {};
    }
    ScopeGuard wipe_part([&] { cleanse_container(part->plaintext); });

    auto int_r = ike_intermediate_auth(spi_, peer_.responder_spi, keys_->sk_pr(), true,
                                       part->first_payload, part->plaintext);
    ScopeGuard wipe_int_r([&] { cleanse_container(int_r); });

    auto payloads = parse_ike_payload_chain(part->first_payload, part->plaintext);
    ScopeGuard wipe_payloads([&] { cleanse_payloads(payloads); });

    if (payloads.size() != 1 || payloads[0].payload_type != kPayloadKe ||
        payloads[0].body.size() != 4 + mlkem::kMlKem1024CiphertextLength ||
        payloads[0].body[0] != 0x00 || payloads[0].body[1] != 0x25 ||
        payloads[0].body[2] != 0x00 || payloads[0].body[3] != 0x00) {
        throw std::invalid_argument("invalid ML-KEM-1024 IKE_INTERMEDIATE response");
    }

    auto shared = kem_->decapsulate(
        std::span<const std::uint8_t, mlkem::kMlKem1024CiphertextLength>(
            payloads[0].body.data() + 4, mlkem::kMlKem1024CiphertextLength));
    if (!shared) {
        throw std::invalid_argument("ML-KEM-1024 decapsulation failed");
    }
    ScopeGuard wipe_shared([&] { cleanse_container(*shared); });

    auto updated = keys_->after_additional_exchange(*shared);
    cleanse_container(*shared);
    wipe_shared.release();

    const std::array<std::uint8_t, 4> idi{13, 0, 0, 0};
    auto id_auth = hmac_sha512(updated->sk_pi(), idi);
    ScopeGuard wipe_id_auth([&] { cleanse_container(id_auth); });

    const std::array<std::uint8_t, 4> auth_trailer{0x00, 0x00, 0x00, 0x02};
    const std::array<std::span<const std::uint8_t>, 6> signed_parts{{
        initial_packet_,
        peer_.nonce,
        id_auth,
        int_i_,
        int_r,
        auth_trailer,
    }};
    auto auth_digest = ike_null_auth(updated->sk_pi(), signed_parts);
    ScopeGuard wipe_auth([&] { cleanse_container(auth_digest); });

    std::vector<IkePayload> auth_chain(4);
    ScopeGuard wipe_auth_chain([&] { cleanse_payloads(auth_chain); });

    auth_chain[0].payload_type = kPayloadIdi;
    auth_chain[0].body.assign(idi.begin(), idi.end());

    auth_chain[1].payload_type = kPayloadNotify;
    auth_chain[1].body = {0x00, 0x00, 0x40, 0x00};

    auth_chain[2].payload_type = kPayloadIdr;
    auth_chain[2].body = build_control_idr_body();

    auth_chain[3].payload_type = kPayloadAuth;
    auth_chain[3].body.reserve(4 + auth_digest.size());
    auth_chain[3].body.push_back(13);
    auth_chain[3].body.push_back(0);
    auth_chain[3].body.push_back(0);
    auth_chain[3].body.push_back(0);
    auth_chain[3].body.insert(auth_chain[3].body.end(), auth_digest.begin(), auth_digest.end());

    auto plaintext = encode_ike_payload_chain(auth_chain);
    ScopeGuard wipe_plaintext([&] { cleanse_container(plaintext); });

    auto new_channel =
        IkeProtectedChannel::create(spi_, peer_.responder_spi, updated->sk_ei(), updated->sk_er());
    const auto sealed =
        new_channel->seal(kExchangeIkeAuth, 2, kFlagInitiator, kPayloadIdi, plaintext);
    auto framed = frame_packets(sealed);

    kem_.reset();
    keys_ = std::move(updated);
    channel_ = std::move(new_channel);
    int_r_ = int_r;
    stage_ = IkeControlStage::Authentication;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkeControlSession::handle_authentication(
    std::span<const std::uint8_t> packet) {
    auto part = channel_->receive(packet, kExchangeIkeAuth, 2, kFlagResponse);
    if (!part) {
        return {};
    }
    ScopeGuard wipe_part([&] { cleanse_container(part->plaintext); });

    verify_watch_control_auth(part->first_payload, part->plaintext, keys_->sk_pr(), peer_packet_,
                              nonce_, int_i_, int_r_);

    auto pin_select = encode_pin_select_payload();
    ScopeGuard wipe_pin_select([&] { cleanse_container(pin_select); });

    const auto sealed = channel_->seal(kExchangeInformational, 3, kFlagInitiator, kPayloadNotify,
                                       pin_select);
    auto framed = frame_packets(sealed);

    stage_ = IkeControlStage::SelectingCode;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkeControlSession::handle_pin_challenge(
    std::span<const std::uint8_t> packet) {
    if (packet.size() < kIkeHeaderLength) {
        throw std::invalid_argument("PIN challenge packet shorter than IKE header");
    }

    const bool is_peer_request = (packet[19] == 0);
    auto part = is_peer_request ? channel_->receive(packet, kExchangeInformational, 0, 0)
                                : channel_->receive(packet, kExchangeInformational, 3, kFlagResponse);
    if (!part) {
        return {};
    }
    ScopeGuard wipe_part([&] { cleanse_container(part->plaintext); });

    if (!is_peer_request && part->first_payload == 0 && part->plaintext.empty()) {
        return {};
    }

    auto salt = parse_pin_salt_payload(part->first_payload, part->plaintext);
    ScopeGuard wipe_salt([&] { cleanse_container(salt); });

    if (!pin_salt_.empty()) {
        if (salt.size() != pin_salt_.size() ||
            CRYPTO_memcmp(salt.data(), pin_salt_.data(), salt.size()) != 0) {
            throw std::invalid_argument("conflicting PIN salt received");
        }
    }

    std::vector<std::vector<std::uint8_t>> framed;
    if (is_peer_request) {
        const auto ack =
            channel_->seal(kExchangeInformational, 0, kFlagInitiatorResponse, 0, {});
        framed = frame_packets(ack);
    }

    if (pin_salt_.empty()) {
        pin_salt_ = std::move(salt);
        wipe_salt.release();
    }
    stage_ = IkeControlStage::PinRequired;
    return framed;
}

}  // namespace aw
