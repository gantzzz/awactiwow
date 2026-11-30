#include "aw/nwsc_handshake.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace aw {
namespace {

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept { EVP_PKEY_free(pkey); }
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* ctx) const noexcept { EVP_MD_CTX_free(ctx); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

constexpr std::size_t kSplitterMaxBufferBytes =
    kNwscNormalFixedFrameLength + kNwscMaxServiceLength + 65536;

[[nodiscard]] std::array<std::uint8_t, kNwscPublicKeyLength> derive_ed25519_public(
    std::span<const std::uint8_t, kNwscPrivateKeyLength> private_key) {
    EvpPkeyPtr pkey(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, private_key.data(), private_key.size()));
    if (!pkey) {
        throw std::runtime_error("failed to load Ed25519 private key");
    }
    std::array<std::uint8_t, kNwscPublicKeyLength> pub{};
    std::size_t pub_len = pub.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) != 1 ||
        pub_len != pub.size()) {
        throw std::runtime_error("failed to derive Ed25519 public key");
    }
    return pub;
}

[[nodiscard]] bool is_valid_splitter_body_length(std::uint16_t body_len) noexcept {
    if (body_len == kNwscFeedbackBodyLength || body_len == kNwscOperationBodyLength) {
        return true;
    }
    return body_len >= kNwscNormalFixedBodyLength &&
           body_len <= kNwscNormalFixedBodyLength + kNwscMaxServiceLength;
}

}  // namespace

NwscKeyUpdate NwscRemoteKeyStore::observe_feedback(const NwscFeedback& feedback) {
    if (has_key_ && feedback.reply_sequence < sequence_) {
        return NwscKeyUpdate::ignored_older;
    }
    const bool had_key = has_key_;
    const bool same_key = had_key && (public_ == feedback.public_key);
    public_ = feedback.public_key;
    sequence_ = feedback.reply_sequence;
    has_key_ = true;

    if (!had_key) {
        return NwscKeyUpdate::stored_first;
    }
    return same_key ? NwscKeyUpdate::stored_same_key : NwscKeyUpdate::stored_replaced_key;
}

NwscVerificationDecision NwscRemoteKeyStore::evaluate(const NwscMessage& request) const {
    std::uint64_t request_sequence = 0;
    if (request.kind == NwscMessage::Kind::NormalStart) {
        request_sequence = request.normal.sequence;
    } else if (request.kind == NwscMessage::Kind::Operation) {
        request_sequence = request.operation.sequence;
    } else {
        throw std::invalid_argument("cannot evaluate NWSC feedback message as a request");
    }

    if (!has_key_) {
        return NwscVerificationDecision::needs_newer_key;
    }
    if (verify_nwsc_signature(request, public_)) {
        return NwscVerificationDecision::verified;
    }
    if (request_sequence > sequence_) {
        return NwscVerificationDecision::needs_newer_key;
    }
    return NwscVerificationDecision::reject_stale_or_forged;
}

void NwscRemoteKeyStore::seed_key(std::span<const std::uint8_t, kNwscPublicKeyLength> public_ed25519) {
    std::copy(public_ed25519.begin(), public_ed25519.end(), public_.begin());
    sequence_ = 0;
    has_key_ = true;
}

NwscHandshake::NwscHandshake(std::span<const std::uint8_t, kNwscPrivateKeyLength> private_ed25519,
                             NwscSequenceAllocator& sequences)
    : public_(derive_ed25519_public(private_ed25519)), sequences_(&sequences) {
    std::copy(private_ed25519.begin(), private_ed25519.end(), private_.begin());
}

NwscHandshake NwscHandshake::derive(std::span<const std::uint8_t> purpose,
                                    std::span<const std::uint8_t, 16> address,
                                    NwscSequenceAllocator& sequences) {
    EvpMdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate EVP_MD_CTX for NWSC key derivation");
    }
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        (!purpose.empty() && EVP_DigestUpdate(ctx.get(), purpose.data(), purpose.size()) != 1) ||
        EVP_DigestUpdate(ctx.get(), address.data(), address.size()) != 1) {
        throw std::runtime_error("SHA-256 update failed during NWSC key derivation");
    }

    std::array<std::uint8_t, kNwscPrivateKeyLength> derived{};
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), derived.data(), &out_len) != 1 || out_len != derived.size()) {
        OPENSSL_cleanse(derived.data(), derived.size());
        throw std::runtime_error("SHA-256 final failed during NWSC key derivation");
    }

    NwscHandshake handshake(derived, sequences);
    OPENSSL_cleanse(derived.data(), derived.size());
    return handshake;
}

std::vector<std::uint8_t> NwscHandshake::make_feedback(std::uint8_t flags) {
    return encode_nwsc_feedback(sequences_->next(), flags, public_);
}

NwscIncomingResult NwscHandshake::reject_incoming(bool by_policy) {
    NwscIncomingResult res;
    res.disposition = by_policy ? NwscIncomingDisposition::rejected_by_policy
                                : NwscIncomingDisposition::rejected_transient;
    res.feedback = make_feedback(by_policy ? kNwscFeedbackRejectedByPolicy : 0);
    return res;
}

NwscIncomingResult NwscHandshake::decide_verified_incoming(const NwscMessage& /*request*/,
                                                           bool service_allowed) {
    if (!service_allowed) {
        return reject_incoming(true);
    }
    NwscIncomingResult res;
    res.disposition = NwscIncomingDisposition::accepted;
    res.feedback = make_feedback(kNwscFeedbackAccepted);
    return res;
}

NwscIncomingResult NwscHandshake::receive_incoming_request(const NwscMessage& request,
                                                           bool service_allowed) {
    if (request.kind == NwscMessage::Kind::Feedback) {
        throw std::invalid_argument("NWSC handshake cannot receive Feedback as an incoming request");
    }
    if (request.kind == NwscMessage::Kind::Operation) {
        NwscIncomingResult res = reject_incoming(false);
        res.retry_hint = (request.operation.operation == kNwscOperationRetry);
        return res;
    }

    switch (remote_keys_.evaluate(request)) {
    case NwscVerificationDecision::verified:
        return decide_verified_incoming(request, service_allowed);
    case NwscVerificationDecision::reject_stale_or_forged:
        return reject_incoming(false);
    case NwscVerificationDecision::needs_newer_key: {
        const bool start_probe = pending_incoming_.empty() && !probe_sequence_.has_value();
        pending_incoming_.push_back(PendingIncoming{request, service_allowed});
        NwscIncomingResult res;
        res.disposition = NwscIncomingDisposition::waiting_for_remote_key;
        res.start_reverse_key_probe = start_probe;
        return res;
    }
    }
    throw std::logic_error("unreachable NwscVerificationDecision");
}

std::pair<std::uint64_t, std::vector<std::uint8_t>> NwscHandshake::start_key_probe(
    std::uint16_t local_port) {
    if (probe_sequence_.has_value()) {
        throw std::invalid_argument("NWSC reverse key probe is already in flight");
    }
    if (local_port == 0) {
        throw std::invalid_argument("NWSC reverse key probe requires non-zero local_port");
    }
    const std::uint64_t seq = sequences_->next();
    auto frame = encode_nwsc_operation_request(local_port, seq, kNwscOperationNoOp, private_);
    probe_sequence_ = seq;
    return {seq, std::move(frame)};
}

std::vector<NwscIncomingResult> NwscHandshake::receive_key_probe_feedback(const NwscFeedback& feedback) {
    (void)remote_keys_.observe_feedback(feedback);
    probe_sequence_.reset();

    std::vector<PendingIncoming> queued;
    queued.swap(pending_incoming_);

    std::vector<NwscIncomingResult> results;
    results.reserve(queued.size());
    for (const auto& item : queued) {
        if (remote_keys_.evaluate(item.request) == NwscVerificationDecision::verified) {
            results.push_back(decide_verified_incoming(item.request, item.service_allowed));
        } else {
            results.push_back(reject_incoming(false));
        }
    }
    return results;
}

std::vector<std::vector<std::uint8_t>> NwscFrameSplitter::push(std::span<const std::uint8_t> bytes) {
    if (bytes.size() > kSplitterMaxBufferBytes - buffer_.size()) {
        throw std::invalid_argument("NWSC frame splitter buffer capacity exceeded");
    }
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());

    std::vector<std::vector<std::uint8_t>> frames;
    std::size_t offset = 0;
    while (buffer_.size() - offset >= kNwscLengthPrefixLength) {
        const std::uint16_t body_len = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(buffer_[offset]) << 8) |
            static_cast<std::uint16_t>(buffer_[offset + 1]));
        if (!is_valid_splitter_body_length(body_len)) {
            buffer_.clear();
            throw std::invalid_argument("invalid NWSC body_length in frame stream");
        }
        const std::size_t frame_len = kNwscLengthPrefixLength + static_cast<std::size_t>(body_len);
        if (buffer_.size() - offset < frame_len) {
            break;
        }
        frames.emplace_back(buffer_.begin() + static_cast<std::ptrdiff_t>(offset),
                            buffer_.begin() + static_cast<std::ptrdiff_t>(offset + frame_len));
        offset += frame_len;
    }

    if (offset > 0) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset));
    }
    return frames;
}

}  // namespace aw
