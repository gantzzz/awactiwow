#include "aw/ertm_session.hpp"

#include "aw/framing.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::uint8_t kSequenceMask = 0x3FU;
constexpr std::uint16_t kMinDynamicCid = 0x0040U;
constexpr std::size_t kHistoryCapacity = 64U;
constexpr std::size_t kMaxTimeoutBurst = 4U;
constexpr std::size_t kMaxReplayBurst = 8U;
constexpr std::uint8_t kMaxInWindowDistance = 32U;

constexpr std::uint8_t kSupervisoryRr = 0U;
constexpr std::uint8_t kSupervisoryRej = 1U;
constexpr std::uint8_t kSupervisoryRnr = 2U;
constexpr std::uint8_t kSupervisorySrej = 3U;

constexpr std::uint8_t kSarUnsegmented = 0U;
constexpr std::uint8_t kSarStart = 1U;
constexpr std::uint8_t kSarContinuation = 2U;
constexpr std::uint8_t kSarEnd = 3U;

[[nodiscard]] constexpr std::uint8_t increment_sequence(std::uint8_t seq) noexcept {
    return static_cast<std::uint8_t>((static_cast<unsigned>(seq) + 1U) & kSequenceMask);
}

[[nodiscard]] constexpr std::uint8_t sequence_distance(std::uint8_t from, std::uint8_t to) noexcept {
    return static_cast<std::uint8_t>((static_cast<unsigned>(to) + 64U - static_cast<unsigned>(from)) & kSequenceMask);
}

[[nodiscard]] std::uint64_t steady_now_ms() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    return ms > 0 ? static_cast<std::uint64_t>(ms) : 0ULL;
}

void wipe_vector(std::vector<std::uint8_t>& buffer) noexcept {
    if (!buffer.empty()) {
        OPENSSL_cleanse(buffer.data(), buffer.size());
        buffer.clear();
    }
}

}  // namespace

std::int64_t ertm_retransmit_delay_ms(int sends_of_this_sequence) {
    if (sends_of_this_sequence < 1) {
        throw std::invalid_argument("sends_of_this_sequence must be at least 1");
    }
    if (sends_of_this_sequence <= 4) {
        return 0;
    }
    if (sends_of_this_sequence <= 12) {
        return 5000;
    }
    return 30000;
}

bool ertm_peer_is_silent(std::uint64_t now_ms, std::uint64_t last_inbound_ms, std::size_t outstanding_count) {
    if (outstanding_count == 0 || last_inbound_ms == 0 || now_ms < last_inbound_ms) {
        return false;
    }
    return (now_ms - last_inbound_ms) >= kErtmSilenceHoldMs;
}

ErtmSession::ErtmSession(std::uint16_t local_cid, std::uint16_t remote_cid, bool fcs_enabled)
    : local_cid_(local_cid), remote_cid_(remote_cid), fcs_enabled_(fcs_enabled) {
    if (local_cid_ < kMinDynamicCid || remote_cid_ < kMinDynamicCid) {
        throw std::invalid_argument("ERTM session requires dynamic L2CAP CIDs >= 0x0040");
    }
}

ErtmSession::~ErtmSession() {
    clear_retained();
}

void ErtmSession::require_usable() const {
    if (poisoned_) {
        throw std::logic_error("ERTM session is poisoned");
    }
}

void ErtmSession::clear_retained() noexcept {
    for (auto& entry : unacknowledged_) {
        wipe_vector(entry.encoded);
    }
    unacknowledged_.clear();

    for (auto& entry : history_) {
        wipe_vector(entry.encoded);
    }
    history_.clear();

    for (auto& sdu : pending_) {
        wipe_vector(sdu);
    }
    pending_.clear();
    pending_bytes_ = 0;

    wipe_vector(reassembly_);
    reassembly_open_ = false;
}

bool ErtmSession::enqueue_pending(std::span<const std::uint8_t> sdu) {
    require_usable();
    if (sdu.size() > kMaxSduSize) {
        throw std::invalid_argument("SDU exceeds kMaxSduSize");
    }
    constexpr std::size_t kMaxPendingBytes = kMaxPendingSdus * kMaxSduSize;
    if (pending_.size() >= kMaxPendingSdus || sdu.size() > kMaxPendingBytes - pending_bytes_) {
        return false;
    }
    pending_.emplace_back(sdu.begin(), sdu.end());
    pending_bytes_ += sdu.size();
    return true;
}

bool ErtmSession::enqueue_priority(std::span<const std::uint8_t> sdu) {
    if (sdu.size() > kMaxSduSize) {
        throw std::invalid_argument("SDU exceeds kMaxSduSize");
    }
    constexpr std::size_t kMaxPendingBytes = kMaxPendingSdus * kMaxSduSize;
    if (sdu.size() > kMaxPendingBytes - pending_bytes_) {
        return false;
    }
    pending_.emplace_front(sdu.begin(), sdu.end());
    pending_bytes_ += sdu.size();
    return true;
}

std::vector<std::vector<std::uint8_t>> ErtmSession::pump_pending(std::uint64_t now_ms) {
    require_usable();
    std::vector<std::vector<std::uint8_t>> outbound;
    while (!pending_.empty() && can_send_now()) {
        if (unacknowledged_.empty()) {
            last_ack_progress_ms_ = steady_now_ms();
        }
        std::vector<std::uint8_t> sdu = std::move(pending_.front());
        pending_.pop_front();
        pending_bytes_ -= sdu.size();

        auto encoded = encode_l2cap_ertm_information_frame(remote_cid_, next_tx_, next_rx_, sdu, fcs_enabled_);
        wipe_vector(sdu);

        unacknowledged_.push_back(SentFrame{next_tx_, encoded, 1, now_ms});
        next_tx_ = increment_sequence(next_tx_);
        outbound.push_back(std::move(encoded));
    }
    return outbound;
}

std::vector<std::uint8_t> ErtmSession::send_information(std::span<const std::uint8_t> sdu, std::uint64_t now_ms) {
    require_usable();
    if (sdu.size() > kMaxSduSize) {
        throw std::invalid_argument("SDU exceeds kMaxSduSize");
    }
    if (transmit_blocked() || unacknowledged_.size() >= kWindowSize) {
        throw std::logic_error("ERTM transmit window is blocked or full");
    }
    if (unacknowledged_.empty()) {
        last_ack_progress_ms_ = steady_now_ms();
    }
    auto encoded = encode_l2cap_ertm_information_frame(remote_cid_, next_tx_, next_rx_, sdu, fcs_enabled_);
    unacknowledged_.push_back(SentFrame{next_tx_, encoded, 1, now_ms});
    next_tx_ = increment_sequence(next_tx_);
    return encoded;
}

std::vector<std::uint8_t> ErtmSession::clone_for_retransmit(const SentFrame& frame) const {
    return update_l2cap_ertm_request_sequence(remote_cid_, frame.encoded, next_rx_, fcs_enabled_);
}

std::vector<std::vector<std::uint8_t>> ErtmSession::copy_unacknowledged(std::size_t limit) const {
    require_usable();
    if (transmit_blocked()) {
        return {};
    }
    const std::size_t count = std::min(limit, unacknowledged_.size());
    std::vector<std::vector<std::uint8_t>> copies;
    copies.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        copies.push_back(clone_for_retransmit(unacknowledged_[i]));
    }
    return copies;
}

std::vector<std::uint8_t> ErtmSession::copy_oldest_unacknowledged() const {
    require_usable();
    if (transmit_blocked() || unacknowledged_.empty()) {
        return {};
    }
    return clone_for_retransmit(unacknowledged_.front());
}

std::vector<std::vector<std::uint8_t>> ErtmSession::timeout_retransmit(std::uint64_t now_ms) {
    require_usable();
    if (peer_busy_ || unacknowledged_.empty()) {
        return {};
    }
    SentFrame& oldest = unacknowledged_.front();
    const auto delay = static_cast<std::uint64_t>(ertm_retransmit_delay_ms(oldest.sends));
    if (now_ms < oldest.last_sent_ms || (now_ms - oldest.last_sent_ms) < delay) {
        return {};
    }

    poll_outstanding_ = false;
    ++oldest.sends;
    oldest.last_sent_ms = now_ms;

    const std::size_t count = std::min(kMaxTimeoutBurst, unacknowledged_.size());
    std::vector<std::vector<std::uint8_t>> copies;
    copies.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        copies.push_back(clone_for_retransmit(unacknowledged_[i]));
    }
    return copies;
}

bool ErtmSession::expire_peer_busy(std::uint64_t now_ms) {
    if (!peer_busy_) {
        return false;
    }
    if (peer_busy_since_ms_ == 0) {
        peer_busy_since_ms_ = now_ms;
        return false;
    }
    if (now_ms < peer_busy_since_ms_ || (now_ms - peer_busy_since_ms_) < kPeerBusyTimeoutMs) {
        return false;
    }
    peer_busy_ = false;
    peer_busy_since_ms_ = 0;
    return true;
}

std::vector<std::uint8_t> ErtmSession::build_receiver_ready() const {
    require_usable();
    return encode_l2cap_ertm_supervisory(remote_cid_, kSupervisoryRr, next_rx_, false, false, fcs_enabled_);
}

std::vector<std::uint8_t> ErtmSession::build_receiver_ready_poll() {
    require_usable();
    if (!poll_outstanding_) {
        reject_during_poll_ = false;
        selective_during_poll_.reset();
    }
    poll_outstanding_ = true;
    return encode_l2cap_ertm_supervisory(remote_cid_, kSupervisoryRr, next_rx_, true, false, fcs_enabled_);
}

std::optional<std::vector<std::uint8_t>> ErtmSession::poll_if_stalled() {
    require_usable();
    const std::uint64_t now = steady_now_ms();
    if (poll_outstanding_) {
        if (unacknowledged_.empty() || (now >= poll_sent_ms_ && (now - poll_sent_ms_) >= kPollTimeoutMs)) {
            poll_outstanding_ = false;
            last_ack_progress_ms_ = now;
        }
        return std::nullopt;
    }
    if (unacknowledged_.empty() || unacknowledged_.size() >= kWindowSize) {
        return std::nullopt;
    }
    if (last_ack_progress_ms_ == 0) {
        last_ack_progress_ms_ = now;
        return std::nullopt;
    }
    if (now < last_ack_progress_ms_ || (now - last_ack_progress_ms_) < kPollAfterMs) {
        return std::nullopt;
    }
    auto poll_frame = build_receiver_ready_poll();
    poll_sent_ms_ = now;
    return poll_frame;
}

bool ErtmSession::ack_in_window(std::uint8_t request_sequence) const {
    const std::uint8_t base = unacknowledged_.empty() ? next_tx_ : unacknowledged_.front().sequence;
    return sequence_distance(base, request_sequence) <= unacknowledged_.size();
}

void ErtmSession::acknowledge(std::uint8_t request_sequence) {
    const std::uint8_t base = unacknowledged_.empty() ? next_tx_ : unacknowledged_.front().sequence;
    const std::size_t count = sequence_distance(base, request_sequence);
    if (count > unacknowledged_.size()) {
        return;
    }
    if (count > 0) {
        last_ack_progress_ms_ = steady_now_ms();
        acknowledgement_progress_count_ += count;
    }
    for (std::size_t i = 0; i < count; ++i) {
        history_.push_back(std::move(unacknowledged_.front()));
        unacknowledged_.pop_front();
        while (history_.size() > kHistoryCapacity) {
            wipe_vector(history_.front().encoded);
            history_.pop_front();
        }
    }
    if (unacknowledged_.empty()) {
        poll_outstanding_ = false;
    }
}

const ErtmSession::SentFrame* ErtmSession::find_frame(std::uint8_t sequence) const {
    for (const auto& sent : unacknowledged_) {
        if (sent.sequence == sequence) {
            return &sent;
        }
    }
    const std::uint8_t base = unacknowledged_.empty() ? next_tx_ : unacknowledged_.front().sequence;
    const std::uint8_t behind = sequence_distance(sequence, base);
    if (behind >= 1U && behind < kMaxInWindowDistance &&
        static_cast<std::size_t>(behind) + unacknowledged_.size() <= kWindowSize &&
        static_cast<std::size_t>(behind) <= history_.size()) {
        const auto& candidate = history_[history_.size() - static_cast<std::size_t>(behind)];
        if (candidate.sequence == sequence) {
            return &candidate;
        }
    }
    return nullptr;
}

std::vector<std::vector<std::uint8_t>> ErtmSession::replay_recent_history(std::uint8_t request_sequence) const {
    const std::uint8_t oldest = unacknowledged_.empty() ? next_tx_ : unacknowledged_.front().sequence;
    const std::uint8_t missing = sequence_distance(request_sequence, oldest);
    if (missing < 1U || missing >= kMaxInWindowDistance ||
        static_cast<std::size_t>(missing) + unacknowledged_.size() > kWindowSize) {
        return {};
    }
    if (last_information_ack_.has_value() && ack_in_window(*last_information_ack_)) {
        const std::uint8_t gap = sequence_distance(request_sequence, *last_information_ack_);
        if (gap > 0U && gap < kMaxInWindowDistance) {
            return {};
        }
    }

    const std::size_t limit = std::min<std::size_t>(kMaxReplayBurst, missing);
    std::vector<std::vector<std::uint8_t>> replayed;
    replayed.reserve(limit);
    std::uint8_t seq = request_sequence;
    for (std::size_t i = 0; i < limit; ++i, seq = increment_sequence(seq)) {
        const SentFrame* frame = find_frame(seq);
        if (frame == nullptr) {
            break;
        }
        replayed.push_back(clone_for_retransmit(*frame));
    }
    return replayed;
}

void ErtmSession::append_reassembly(std::span<const std::uint8_t> part) {
    if (part.size() > kMaxReassembledSdu - reassembly_.size()) {
        throw std::runtime_error("ERTM reassembled SDU exceeds maximum length");
    }
    reassembly_.insert(reassembly_.end(), part.begin(), part.end());
}

ErtmInboundResult ErtmSession::accept(std::span<const std::uint8_t> payload) {
    require_usable();

    try {
        const L2capErtmFrame frame = decode_l2cap_ertm_frame(local_cid_, payload, fcs_enabled_);

        const bool is_unpolled_srej =
            frame.supervisory && frame.supervisory_function == kSupervisorySrej && !frame.poll;
        bool stale_rr = false;
        if (!is_unpolled_srej) {
            if (frame.supervisory && frame.supervisory_function != kSupervisoryRej &&
                last_information_ack_.has_value() && ack_in_window(*last_information_ack_)) {
                const std::uint8_t ahead_of_req =
                    sequence_distance(frame.request_sequence, *last_information_ack_);
                stale_rr = (ahead_of_req > 0U && ahead_of_req < kMaxInWindowDistance);
            }
            if (!frame.supervisory && ack_in_window(frame.request_sequence)) {
                last_information_ack_ = frame.request_sequence;
            }
            if (!stale_rr) {
                acknowledge(frame.request_sequence);
            }
        }

        ErtmInboundResult result;
        if (frame.supervisory) {
            result.supervision = true;
            result.supervision_function = frame.supervisory_function;
            result.supervision_sequence = frame.request_sequence;
            result.supervision_poll = frame.poll;
            result.supervision_final = frame.final_bit;
        }

        const bool answers_poll = frame.final_bit && poll_outstanding_;
        if (answers_poll) {
            poll_outstanding_ = false;
        }

        if (!frame.supervisory) {
            const std::uint8_t ahead = sequence_distance(next_rx_, frame.tx_sequence);
            if (ahead == 0U) {
                next_rx_ = increment_sequence(next_rx_);
                result.acknowledgement_recommended = true;
                switch (frame.sar) {
                    case kSarUnsegmented:
                        if (reassembly_open_) {
                            throw std::runtime_error("unsegmented ERTM I-frame during open SAR reassembly");
                        }
                        result.delivered_sdu.push_back(frame.information);
                        break;
                    case kSarStart:
                        if (reassembly_open_) {
                            throw std::runtime_error("SAR start I-frame during open SAR reassembly");
                        }
                        if (frame.information.size() > kMaxReassembledSdu) {
                            throw std::runtime_error("SAR start exceeds maximum reassembled SDU size");
                        }
                        reassembly_ = frame.information;
                        reassembly_open_ = true;
                        break;
                    case kSarContinuation:
                        if (!reassembly_open_) {
                            throw std::runtime_error("SAR continuation without open SAR reassembly");
                        }
                        append_reassembly(frame.information);
                        break;
                    case kSarEnd:
                        if (!reassembly_open_) {
                            throw std::runtime_error("SAR end without open SAR reassembly");
                        }
                        append_reassembly(frame.information);
                        result.delivered_sdu.push_back(std::move(reassembly_));
                        reassembly_.clear();
                        reassembly_open_ = false;
                        break;
                    default:
                        throw std::runtime_error("invalid ERTM SAR value");
                }
            } else if (ahead < kMaxInWindowDistance) {
                result.outbound_frames.push_back(
                    encode_l2cap_ertm_supervisory(remote_cid_, kSupervisoryRej, next_rx_, false, false, fcs_enabled_));
            } else {
                result.outbound_frames.push_back(build_receiver_ready());
            }

            if (answers_poll && !reject_during_poll_) {
                auto window_copies = copy_unacknowledged(kWindowSize);
                result.outbound_frames.insert(result.outbound_frames.end(),
                                              std::make_move_iterator(window_copies.begin()),
                                              std::make_move_iterator(window_copies.end()));
            }
            if (answers_poll) {
                reject_during_poll_ = false;
                selective_during_poll_.reset();
            }
            return result;
        }

        switch (frame.supervisory_function) {
            case kSupervisoryRr: {
                peer_busy_ = false;
                peer_busy_since_ms_ = 0;
                if (answers_poll && !reject_during_poll_) {
                    result.outbound_frames = copy_unacknowledged(kWindowSize);
                } else if (!answers_poll && !stale_rr) {
                    result.outbound_frames = replay_recent_history(frame.request_sequence);
                }
                if (answers_poll) {
                    reject_during_poll_ = false;
                }
                break;
            }
            case kSupervisoryRej: {
                peer_busy_ = false;
                peer_busy_since_ms_ = 0;
                if (!answers_poll || !reject_during_poll_) {
                    for (const auto& sent : unacknowledged_) {
                        if (sequence_distance(frame.request_sequence, sent.sequence) < kMaxInWindowDistance) {
                            result.outbound_frames.push_back(clone_for_retransmit(sent));
                        }
                    }
                }
                if (answers_poll) {
                    reject_during_poll_ = false;
                } else if (poll_outstanding_) {
                    reject_during_poll_ = true;
                }
                break;
            }
            case kSupervisoryRnr: {
                peer_busy_ = true;
                peer_busy_since_ms_ = 0;
                break;
            }
            case kSupervisorySrej: {
                peer_busy_ = false;
                peer_busy_since_ms_ = 0;
                const SentFrame* found = find_frame(frame.request_sequence);
                if (found != nullptr && (!answers_poll || selective_during_poll_ != frame.request_sequence)) {
                    result.outbound_frames.push_back(clone_for_retransmit(*found));
                }
                if (answers_poll) {
                    selective_during_poll_.reset();
                } else if (poll_outstanding_ && found != nullptr) {
                    selective_during_poll_ = frame.request_sequence;
                }
                break;
            }
            default:
                throw std::runtime_error("invalid ERTM supervisory function");
        }

        if (frame.poll) {
            result.outbound_frames.push_back(
                encode_l2cap_ertm_supervisory(remote_cid_, kSupervisoryRr, next_rx_, false, true, fcs_enabled_));
        }
        return result;
    } catch (...) {
        poisoned_ = true;
        clear_retained();
        throw;
    }
}

}  // namespace aw
