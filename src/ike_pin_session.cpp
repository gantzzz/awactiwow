#include "aw/ike_pin_session.hpp"

#include "aw/crypto.hpp"
#include "aw/framing.hpp"
#include "aw/ike.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {

namespace {

constexpr std::size_t kIkeHeaderLength = 28;
constexpr std::size_t kMaxQueuedNotifies = 16;
constexpr std::uint8_t kPayloadKe = 34;
constexpr std::uint8_t kPayloadIdi = 35;
constexpr std::uint8_t kPayloadIdr = 36;
constexpr std::uint8_t kPayloadAuth = 39;
constexpr std::uint8_t kPayloadNotify = 41;
constexpr std::uint8_t kPayloadGspm = 49;
constexpr std::uint8_t kPayloadSkf = 53;
constexpr std::uint8_t kExchangeIkeAuth = 35;
constexpr std::uint8_t kExchangeInformational = 37;
constexpr std::uint8_t kExchangeIntermediate = 43;
constexpr std::uint8_t kFlagInitiator = 0x08;
constexpr std::uint8_t kFlagResponse = 0x20;
constexpr std::uint8_t kFlagInitiatorResponse = 0x28;
constexpr std::uint32_t kOobResendMessageId = 6;
constexpr std::uint8_t kKindAck = 1;
constexpr std::uint8_t kKindWatch = 2;
constexpr std::uint8_t kKindResendAck = 3;
constexpr std::string_view kSaltedPinResponderId =
    "com.apple.networkrelay.companionlink.pairing.auth.saltedPin";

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

void cleanse_notifies(std::vector<PairingNotify>& notifies) noexcept {
    for (auto& n : notifies) {
        cleanse_container(n.data);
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

void append_bytes(std::vector<std::uint8_t>& dst, std::span<const std::uint8_t> src) {
    dst.insert(dst.end(), src.begin(), src.end());
}

}  // namespace

IkePinSession::IkePinSession(std::array<std::uint8_t, 44> seed,
                             std::array<std::uint8_t, 64> ppk)
    : seed_(seed), ppk_(ppk) {}

IkePinSession::~IkePinSession() {
    cleanse_container(secret_);
    cleanse_container(nonce_);
    cleanse_container(seed_);
    cleanse_container(ppk_);
    cleanse_container(authentication_);
    cleanse_container(int_i_);
    cleanse_container(int_r_);
    cleanse_container(share_i_);
    cleanse_container(share_r_);
    if (shared_) {
        cleanse_container(*shared_);
        shared_.reset();
    }
    if (peer_notifies_) {
        cleanse_container(peer_notifies_->bluetooth_oob);
        cleanse_container(peer_notifies_->class_d_keys);
        cleanse_container(peer_notifies_->class_c_keys);
        cleanse_container(peer_notifies_->identity);
        peer_notifies_.reset();
    }
    for (auto& pkt : queued_notifies_) {
        cleanse_container(pkt);
    }
}

std::unique_ptr<IkePinSession> IkePinSession::create(
    std::span<const std::uint8_t> pin_ascii_digits,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t, 12> setup_binding) {
    auto material = derive_watch_pin_material(pin_ascii_digits, salt, setup_binding);
    if (!material) {
        throw std::invalid_argument("invalid PIN or salt material");
    }
    ScopeGuard wipe_material([&] {
        cleanse_container(material->spake2_seed);
        cleanse_container(material->ppk);
    });

    std::unique_ptr<IkePinSession> session(
        new IkePinSession(material->spake2_seed, material->ppk));
    fill_random_bytes(session->spi_);
    if (std::all_of(session->spi_.begin(), session->spi_.end(),
                    [](std::uint8_t b) { return b == 0; })) {
        session->spi_[7] = 1;
    }
    fill_random_bytes(session->nonce_);
    fill_random_bytes(session->secret_);

    const auto public_key = derive_x448_public_key(session->secret_);
    session->initial_packet_ =
        encode_watch_sa_init(session->spi_, session->nonce_, public_key, true);
    return session;
}

std::vector<std::uint8_t> IkePinSession::start() const {
    return encode_uike_packet(initial_packet_);
}

const PeerPairingSummary* IkePinSession::peer_notify_summary() const noexcept {
    if (!peer_notifies_) {
        return nullptr;
    }
    return &peer_notifies_->summary;
}

std::vector<std::uint8_t> IkePinSession::salted_pin_identity() const {
    std::vector<std::uint8_t> idr;
    idr.reserve(4 + kSaltedPinResponderId.size());
    idr.push_back(11);
    idr.push_back(0);
    idr.push_back(0);
    idr.push_back(0);
    idr.insert(idr.end(), kSaltedPinResponderId.begin(), kSaltedPinResponderId.end());
    return idr;
}

std::array<std::uint8_t, 64> IkePinSession::authentication(bool responder) const {
    if (!shared_) {
        throw std::logic_error("SPAKE2+ shared key unavailable for AUTH");
    }
    const auto& prime = responder ? keys_->sk_pr() : keys_->sk_pi();
    const std::vector<std::uint8_t> id =
        responder ? salted_pin_identity() : std::vector<std::uint8_t>{13, 0, 0, 0};

    auto id_auth = hmac_sha512(prime, id);
    ScopeGuard wipe_id_auth([&] { cleanse_container(id_auth); });

    std::array<std::uint8_t, kSpakePointLength * 2> gspm_input{};
    ScopeGuard wipe_gspm_input([&] { cleanse_container(gspm_input); });
    if (responder) {
        std::copy(share_r_.begin(), share_r_.end(), gspm_input.begin());
        std::copy(share_i_.begin(), share_i_.end(),
                  gspm_input.begin() + static_cast<std::ptrdiff_t>(kSpakePointLength));
    } else {
        std::copy(share_i_.begin(), share_i_.end(), gspm_input.begin());
        std::copy(share_r_.begin(), share_r_.end(),
                  gspm_input.begin() + static_cast<std::ptrdiff_t>(kSpakePointLength));
    }

    auto gspm = hmac_sha512(prime, gspm_input);
    ScopeGuard wipe_gspm([&] { cleanse_container(gspm); });

    const auto& sa_packet = responder ? peer_packet_ : initial_packet_;
    const std::span<const std::uint8_t> peer_nonce = responder ? nonce_ : peer_.nonce;
    const std::array<std::uint8_t, 4> trailer{0x00, 0x00, 0x00, 0x02};

    std::vector<std::uint8_t> signed_octets;
    signed_octets.reserve(sa_packet.size() + peer_nonce.size() + id_auth.size() + int_i_.size() +
                          int_r_.size() + trailer.size() + gspm.size());
    ScopeGuard wipe_signed([&] { cleanse_container(signed_octets); });

    append_bytes(signed_octets, sa_packet);
    append_bytes(signed_octets, peer_nonce);
    append_bytes(signed_octets, id_auth);
    append_bytes(signed_octets, int_i_);
    append_bytes(signed_octets, int_r_);
    append_bytes(signed_octets, trailer);
    append_bytes(signed_octets, gspm);

    return hmac_sha512(*shared_, signed_octets);
}

std::vector<std::vector<std::uint8_t>> IkePinSession::handle_decoded_packet(
    std::span<const std::uint8_t> packet) {
    switch (stage_) {
        case IkePinStage::SaInit:
            return handle_sa_init(packet);
        case IkePinStage::AdditionalKeyExchange:
            return handle_additional_key_exchange(packet);
        case IkePinStage::Share:
            return handle_share(packet);
        case IkePinStage::Confirmation:
            return handle_confirmation(packet);
        case IkePinStage::Authentication:
            return handle_authentication(packet);
        case IkePinStage::Authenticated:
            throw std::logic_error("PIN session already authenticated");
        case IkePinStage::NotifyCollecting:
        case IkePinStage::NotifiesExchanged:
            return handle_private_notifies(packet);
    }
    throw std::logic_error("invalid PIN SA stage");
}

std::vector<std::vector<std::uint8_t>> IkePinSession::handle_sa_init(
    std::span<const std::uint8_t> packet) {
    const auto peer = parse_watch_sa_response(packet, spi_, true);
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
    stage_ = IkePinStage::AdditionalKeyExchange;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkePinSession::handle_additional_key_exchange(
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
        payloads[0].body[0] != 0 || payloads[0].body[1] != 37) {
        throw std::invalid_argument("invalid ML-KEM-1024 response in PIN SA");
    }

    auto shared = kem_->decapsulate(
        std::span<const std::uint8_t, mlkem::kMlKem1024CiphertextLength>(
            payloads[0].body.data() + 4, mlkem::kMlKem1024CiphertextLength));
    if (!shared) {
        throw std::invalid_argument("ML-KEM-1024 decapsulation failed in PIN SA");
    }
    ScopeGuard wipe_shared([&] { cleanse_container(*shared); });

    auto updated = keys_->after_additional_exchange(*shared);
    cleanse_container(*shared);
    wipe_shared.release();
    updated = updated->after_ppk(ppk_);

    std::array<std::uint8_t, 64> spake_salt{};
    std::copy(nonce_.begin(), nonce_.end(), spake_salt.begin());
    std::copy(peer_.nonce.begin(), peer_.nonce.end(), spake_salt.begin() + 32);

    std::array<std::uint8_t, 16> spake_context{};
    std::copy(spi_.begin(), spi_.end(), spake_context.begin());
    std::copy(peer_.responder_spi.begin(), peer_.responder_spi.end(), spake_context.begin() + 8);

    const std::array<std::uint8_t, 4> idi{13, 0, 0, 0};
    const auto idr = salted_pin_identity();

    auto prover = std::make_unique<Spake2Prover>(
        Spake2Prover::create(seed_, spake_salt, spake_context, idi, idr));
    auto share_i = prover->share();
    ScopeGuard wipe_share_i([&] { cleanse_container(share_i); });

    std::vector<IkePayload> chain(5);
    ScopeGuard wipe_chain([&] { cleanse_payloads(chain); });

    chain[0].payload_type = kPayloadIdi;
    chain[0].body.assign(idi.begin(), idi.end());

    chain[1].payload_type = kPayloadNotify;
    chain[1].body = {0x00, 0x00, 0x40, 0x00};

    chain[2].payload_type = kPayloadIdr;
    chain[2].body = idr;

    chain[3].payload_type = kPayloadGspm;
    chain[3].body.assign(share_i.begin(), share_i.end());

    chain[4].payload_type = kPayloadNotify;
    chain[4].body = {0x00, 0x00, 0x40, 0x34, 0x01};

    auto plaintext = encode_ike_payload_chain(chain);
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
    prover_ = std::move(prover);
    share_i_ = share_i;
    stage_ = IkePinStage::Share;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkePinSession::handle_share(
    std::span<const std::uint8_t> packet) {
    auto part = channel_->receive(packet, kExchangeIkeAuth, 2, kFlagResponse);
    if (!part) {
        return {};
    }
    ScopeGuard wipe_part([&] { cleanse_container(part->plaintext); });

    auto payloads = parse_ike_payload_chain(part->first_payload, part->plaintext);
    ScopeGuard wipe_payloads([&] { cleanse_payloads(payloads); });

    if (part->first_payload != kPayloadIdr ||
        (payloads.size() != 2 && payloads.size() != 3) ||
        std::any_of(payloads.begin(), payloads.end(),
                    [](const IkePayload& p) { return p.critical; })) {
        throw std::invalid_argument("invalid SPAKE2+ share payload structure");
    }

    const auto expected_idr = salted_pin_identity();
    if (payloads[0].payload_type != kPayloadIdr || payloads[0].body != expected_idr ||
        payloads[1].payload_type != kPayloadGspm ||
        payloads[1].body.size() != kSpakePointLength) {
        throw std::invalid_argument("invalid peer identity or SPAKE2+ share");
    }

    if (payloads.size() == 3) {
        const std::vector<std::uint8_t> expected_notify{0x00, 0x00, 0x40, 0x34, 0x01};
        if (payloads[2].payload_type != kPayloadNotify || payloads[2].body != expected_notify) {
            throw std::invalid_argument("unexpected trailing notify in SPAKE2+ share");
        }
    }

    SpakePoint share_r{};
    std::copy_n(payloads[1].body.begin(), kSpakePointLength, share_r.begin());
    ScopeGuard wipe_share_r([&] { cleanse_container(share_r); });

    auto confirmation = prover_->process_peer_share(share_r);
    ScopeGuard wipe_confirmation([&] { cleanse_container(confirmation); });

    std::vector<IkePayload> chain(1);
    ScopeGuard wipe_chain([&] { cleanse_payloads(chain); });
    chain[0].payload_type = kPayloadGspm;
    chain[0].body.assign(confirmation.begin(), confirmation.end());

    auto plaintext = encode_ike_payload_chain(chain);
    ScopeGuard wipe_plaintext([&] { cleanse_container(plaintext); });

    const auto sealed =
        channel_->seal(kExchangeIkeAuth, 3, kFlagInitiator, kPayloadGspm, plaintext);
    auto framed = frame_packets(sealed);

    share_r_ = share_r;
    stage_ = IkePinStage::Confirmation;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkePinSession::handle_confirmation(
    std::span<const std::uint8_t> packet) {
    auto part = channel_->receive(packet, kExchangeIkeAuth, 3, kFlagResponse);
    if (!part) {
        return {};
    }
    ScopeGuard wipe_part([&] { cleanse_container(part->plaintext); });

    auto payloads = parse_ike_payload_chain(part->first_payload, part->plaintext);
    ScopeGuard wipe_payloads([&] { cleanse_payloads(payloads); });

    if (payloads.size() != 1 || payloads[0].payload_type != kPayloadGspm ||
        payloads[0].critical || payloads[0].body.size() != kSpakeKeyLength) {
        throw std::invalid_argument("invalid SPAKE2+ confirmation payload");
    }

    auto shared = prover_->finish(payloads[0].body);
    prover_.reset();
    ScopeGuard wipe_local_shared([&] { cleanse_container(shared); });

    shared_ = shared;
    ScopeGuard rollback_shared([&] {
        if (shared_) {
            cleanse_container(*shared_);
            shared_.reset();
        }
    });

    auto auth_i = authentication(false);
    ScopeGuard wipe_auth_i([&] { cleanse_container(auth_i); });

    std::vector<IkePayload> chain(2);
    ScopeGuard wipe_chain([&] { cleanse_payloads(chain); });

    chain[0].payload_type = kPayloadAuth;
    chain[0].body.reserve(4 + auth_i.size());
    chain[0].body.push_back(12);
    chain[0].body.push_back(0);
    chain[0].body.push_back(0);
    chain[0].body.push_back(0);
    chain[0].body.insert(chain[0].body.end(), auth_i.begin(), auth_i.end());

    chain[1].payload_type = kPayloadNotify;
    chain[1].body = {0x00, 0x00, 0x40, 0x34, 0x01};

    auto plaintext = encode_ike_payload_chain(chain);
    ScopeGuard wipe_plaintext([&] { cleanse_container(plaintext); });

    const auto sealed =
        channel_->seal(kExchangeIkeAuth, 4, kFlagInitiator, kPayloadAuth, plaintext);
    auto framed = frame_packets(sealed);

    rollback_shared.release();
    stage_ = IkePinStage::Authentication;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkePinSession::handle_authentication(
    std::span<const std::uint8_t> packet) {
    auto part = channel_->receive(packet, kExchangeIkeAuth, 4, kFlagResponse);
    if (!part) {
        return {};
    }
    ScopeGuard wipe_part([&] { cleanse_container(part->plaintext); });

    auto payloads = parse_ike_payload_chain(part->first_payload, part->plaintext);
    ScopeGuard wipe_payloads([&] { cleanse_payloads(payloads); });

    const std::vector<std::uint8_t> expected_initial_contact{0x00, 0x00, 0x40, 0x00};
    const std::vector<std::uint8_t> expected_ppk_notify{0x00, 0x00, 0x40, 0x34};
    if (payloads.size() != 3 ||
        std::any_of(payloads.begin(), payloads.end(),
                    [](const IkePayload& p) { return p.critical; }) ||
        payloads[0].payload_type != kPayloadNotify ||
        payloads[0].body != expected_initial_contact ||
        payloads[1].payload_type != kPayloadAuth || payloads[1].body.size() != 68 ||
        payloads[1].body[0] != 12 || payloads[1].body[1] != 0 || payloads[1].body[2] != 0 ||
        payloads[1].body[3] != 0 ||
        payloads[2].payload_type != kPayloadNotify || payloads[2].body != expected_ppk_notify) {
        throw std::invalid_argument("invalid responder AUTH payload in PIN SA");
    }

    auto expected = authentication(true);
    ScopeGuard wipe_expected([&] { cleanse_container(expected); });

    if (CRYPTO_memcmp(expected.data(), payloads[1].body.data() + 4, expected.size()) != 0) {
        throw std::invalid_argument("responder GSPM AUTH verification failed");
    }

    if (shared_) {
        cleanse_container(*shared_);
        shared_.reset();
    }
    stage_ = IkePinStage::Authenticated;
    return {};
}

std::vector<std::vector<std::uint8_t>> IkePinSession::begin_private_notifies() {
    if (stage_ != IkePinStage::Authenticated || !channel_) {
        throw std::logic_error("PIN session not ready for private notifies");
    }

    auto local = LocalPairingMaterial::generate();
    auto plaintext = local->notify_plaintext();
    ScopeGuard wipe_plaintext([&] { cleanse_container(plaintext); });

    const auto sealed = channel_->seal(kExchangeInformational, kPairingNotifiesMessageId,
                                       kFlagInitiator, kPayloadNotify, plaintext);
    auto framed = frame_packets(sealed);

    local_notifies_ = std::move(local);
    stage_ = IkePinStage::NotifyCollecting;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkePinSession::resend_pairing_oob() {
    if (stage_ != IkePinStage::NotifiesExchanged || !channel_ || !local_notifies_) {
        throw std::logic_error("PIN session not ready for Bluetooth OOB resend");
    }

    auto plaintext = local_notifies_->bluetooth_oob_plaintext();
    ScopeGuard wipe_plaintext([&] { cleanse_container(plaintext); });

    const auto sealed = channel_->seal(kExchangeInformational, kOobResendMessageId,
                                       kFlagInitiator, kPayloadNotify, plaintext);
    auto framed = frame_packets(sealed);

    oob_resend_sent_ = true;
    return framed;
}

std::vector<std::vector<std::uint8_t>> IkePinSession::handle_private_notifies(
    std::span<const std::uint8_t> packet) {
    auto out = take_private_notify(packet);

    while (collecting_ == 0 && !queued_notifies_.empty()) {
        auto queued = std::move(queued_notifies_.front());
        queued_notifies_.erase(queued_notifies_.begin());
        ScopeGuard wipe_queued([&] { cleanse_container(queued); });

        auto more = take_private_notify(queued);
        out.insert(out.end(), std::make_move_iterator(more.begin()),
                   std::make_move_iterator(more.end()));
    }

    return out;
}

std::vector<std::vector<std::uint8_t>> IkePinSession::take_private_notify(
    std::span<const std::uint8_t> packet) {
    if (packet.size() < kIkeHeaderLength) {
        throw std::invalid_argument("private notify packet shorter than IKE header");
    }

    const auto header = decode_ike_header(packet);
    if (header.exchange_type != kExchangeInformational ||
        (header.flags & static_cast<std::uint8_t>(~kFlagInitiatorResponse)) != 0) {
        throw std::invalid_argument("unexpected IKE header in private notify exchange");
    }

    std::uint8_t kind = 0;
    std::uint8_t expected_flags = 0;
    if (header.message_id == kPairingNotifiesMessageId && header.flags == kFlagResponse) {
        kind = kKindAck;
        expected_flags = kFlagResponse;
    } else if (header.flags == 0) {
        kind = kKindWatch;
        expected_flags = 0;
    } else if (oob_resend_sent_ && header.message_id == kOobResendMessageId &&
               header.flags == kFlagResponse) {
        kind = kKindResendAck;
        expected_flags = kFlagResponse;
    } else if ((header.flags & kFlagResponse) != 0) {
        return {};
    } else {
        throw std::invalid_argument("unrecognized private notify packet");
    }

    if (collecting_ != 0 && collecting_ != kind) {
        if (queued_notifies_.size() >= kMaxQueuedNotifies) {
            throw std::runtime_error("private notify queue full");
        }
        queued_notifies_.emplace_back(packet.begin(), packet.end());
        return {};
    }

    auto part =
        channel_->receive(packet, kExchangeInformational, header.message_id, expected_flags);
    if (!part) {
        if (packet[16] == kPayloadSkf) {
            collecting_ = kind;
        }
        return {};
    }

    collecting_ = 0;
    ScopeGuard wipe_part([&] { cleanse_container(part->plaintext); });

    if (kind == kKindAck) {
        if (part->first_payload != 0 || !part->plaintext.empty()) {
            throw std::invalid_argument("non-empty ACK for private notify batch");
        }
        request_acked_ = true;
        if (watch_request_seen_) {
            stage_ = IkePinStage::NotifiesExchanged;
        }
        return {};
    }

    if (kind == kKindResendAck) {
        if (part->first_payload != 0 || !part->plaintext.empty()) {
            throw std::invalid_argument("non-empty ACK for Bluetooth OOB resend");
        }
        oob_resend_acked_ = true;
        return {};
    }

    if (!watch_request_seen_) {
        try {
            auto notifies = decode_notify_payloads(part->first_payload, part->plaintext);
            ScopeGuard wipe_notifies([&] { cleanse_notifies(notifies); });
            peer_notifies_ = parse_peer_pairing_notifies(notifies);
        } catch (const std::exception&) {
        }
    }

    const auto ack = channel_->seal(kExchangeInformational, header.message_id,
                                    kFlagInitiatorResponse, 0, {});
    auto framed = frame_packets(ack);

    watch_request_seen_ = true;
    if (request_acked_) {
        stage_ = IkePinStage::NotifiesExchanged;
    }
    return framed;
}

}  // namespace aw
