#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <vector>

namespace aw {

struct ErtmInboundResult {
    std::vector<std::vector<std::uint8_t>> delivered_sdu;
    std::vector<std::vector<std::uint8_t>> outbound_frames;
    bool acknowledgement_recommended = false;
    // Inbound supervisory telemetry (RR/REJ/RNR/SREJ) for window logging:
    // filled from the raw frame so callers can report ACK progress, or its
    // absence, without decoding the payload again.
    bool supervision = false;
    int supervision_function = -1;
    std::uint8_t supervision_sequence = 0;
    bool supervision_poll = false;
    bool supervision_final = false;
};

// How long to wait before repeating the same unacked ERTM I-frame. The idle
// poll is 500 ms; live 0.2.222 kept retransmitting one TxSeq at that rate for
// hours, so the first copies are immediate and later ones wait.
[[nodiscard]] std::int64_t ertm_retransmit_delay_ms(int sends_of_this_sequence);

// Unsegmented Apple-pipe profile: modulo-64 sequences, 32-frame transmit
// window, cumulative ACKs, REJ/SREJ and receiver-not-ready/poll handling.
// Segmented SDUs remain outside this class. Returned and
// retained frames can contain secrets and must never be logged.
class ErtmSession final {
public:
    static constexpr std::size_t kWindowSize = 32;
    static constexpr std::size_t kMaxSduSize = 2042;
    // A peer busy period is bounded by kPeerBusyTimeoutMs, but the SETUP
    // burst alone is ~125 SDUs and a busy Watch can hold the window for the
    // whole timeout, so the queue must cover the timeout at burst rate.
    static constexpr std::size_t kMaxPendingSdus = 512;
    // LAPB/ERTM requires an RNR timeout; a Watch busy indication that never
    // clears would otherwise block the link forever (live 2026-11-16).
    static constexpr std::uint64_t kPeerBusyTimeoutMs = 2000;
    // The Watch acknowledges only when it has something to send, so a window
    // with no traffic in the other direction never drains (live 2026-11-16:
    // oldest crept 4 -> 8 while 512 SDUs queued). An RR with P=1 forces the
    // peer to answer with RR+F carrying its cumulative acknowledgement.
    static constexpr std::uint64_t kPollAfterMs = 1000;
    static constexpr std::uint64_t kPollTimeoutMs = 2000;
    // L2CAP caps an SDU at 65535 bytes; a peer that exceeds it is broken.
    static constexpr std::size_t kMaxReassembledSdu = 65535;
    ErtmSession(std::uint16_t local_cid, std::uint16_t remote_cid, bool fcs_enabled);
    ~ErtmSession();
    ErtmSession(const ErtmSession&) = delete;
    ErtmSession& operator=(const ErtmSession&) = delete;

    [[nodiscard]] std::vector<std::uint8_t> send_information(std::span<const std::uint8_t> sdu) {
        return send_information(sdu, 0);
    }
    [[nodiscard]] std::vector<std::uint8_t> send_information(std::span<const std::uint8_t> sdu,
                                                              std::uint64_t now_ms);
    // Pacing: the Watch acknowledges slowly while it sets up the Cloud lanes,
    // and a 32-deep window is easy to fill with one snapshot burst. Callers
    // queue instead of failing, and release frames as acknowledgements arrive
    // (reference ErtmSession keeps its own pending queue).
    [[nodiscard]] bool can_send_now() const noexcept {
        return !poisoned_ && !transmit_blocked() && unacknowledged_.size() < kWindowSize;
    }
    // False when the bounded queue is full; the caller treats that as fatal.
    [[nodiscard]] bool enqueue_pending(std::span<const std::uint8_t> sdu);
    // Control frames (IKE) go ahead of queued TCP segments: a full window must
    // never delay the handshake behind a backlog of transport acknowledgements.
    [[nodiscard]] bool enqueue_priority(std::span<const std::uint8_t> sdu);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> pump_pending(std::uint64_t now_ms);
    [[nodiscard]] std::size_t pending_count() const noexcept { return pending_.size(); }
    [[nodiscard]] ErtmInboundResult accept(std::span<const std::uint8_t> payload);
    [[nodiscard]] std::vector<std::uint8_t> build_receiver_ready() const;
    [[nodiscard]] std::vector<std::uint8_t> build_receiver_ready_poll();
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> copy_unacknowledged(std::size_t limit) const;
    // Exact copy of the oldest unacked I-frame for a timeout retransmission;
    // the retained slot is not consumed. Empty when blocked or nothing unacked.
    [[nodiscard]] std::vector<std::uint8_t> copy_oldest_unacknowledged() const;
    // The oldest unacked I-frame when its retransmission delay elapsed at
    // now_ms. Tracks how many times each sequence went out.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> timeout_retransmit(std::uint64_t now_ms);
    // Clears a peer-busy latch that outlived kPeerBusyTimeoutMs. Returns true
    // when it did, so the caller can log and resume the window immediately.
    bool expire_peer_busy(std::uint64_t now_ms);
    // Returns an RR with P=1 when unacknowledged frames have made no progress
    // for kPollAfterMs, so a silent peer is forced to report its window.
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> poll_if_stalled();
    [[nodiscard]] std::size_t outstanding_count() const noexcept { return unacknowledged_.size(); }
    [[nodiscard]] std::uint64_t acknowledgement_progress_count() const noexcept { return acknowledgement_progress_count_; }
    [[nodiscard]] std::optional<std::uint8_t> oldest_unacknowledged_sequence() const noexcept {
        if (unacknowledged_.empty()) return std::nullopt;
        return unacknowledged_.front().sequence;
    }
    [[nodiscard]] std::uint8_t next_tx_sequence() const noexcept { return next_tx_; }
    [[nodiscard]] std::uint8_t expected_remote_tx_sequence() const noexcept { return next_rx_; }
    [[nodiscard]] bool transmit_blocked() const noexcept { return peer_busy_ || poll_outstanding_; }
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }

private:
    struct SentFrame {
        std::uint8_t sequence;
        std::vector<std::uint8_t> encoded;
        int sends = 1;
        std::uint64_t last_sent_ms = 0;
    };
    void require_usable() const;
    void acknowledge(std::uint8_t request_sequence);
    [[nodiscard]] bool ack_in_window(std::uint8_t request_sequence) const;
    [[nodiscard]] std::vector<std::uint8_t> clone_for_retransmit(const SentFrame& frame) const;
    [[nodiscard]] const SentFrame* find_frame(std::uint8_t sequence) const;
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> replay_recent_history(std::uint8_t request_sequence) const;
    void clear_retained() noexcept;
    void append_reassembly(std::span<const std::uint8_t> part);

    std::uint16_t local_cid_;
    std::uint16_t remote_cid_;
    bool fcs_enabled_;
    std::deque<SentFrame> unacknowledged_;
    std::deque<SentFrame> history_;
    std::deque<std::vector<std::uint8_t>> pending_;
    std::size_t pending_bytes_ = 0;
    std::vector<std::uint8_t> reassembly_;
    bool reassembly_open_ = false;
    std::uint8_t next_tx_ = 0;
    std::uint8_t next_rx_ = 0;
    bool peer_busy_ = false;
    std::uint64_t peer_busy_since_ms_ = 0;
    bool poll_outstanding_ = false;
    std::uint64_t poll_sent_ms_ = 0;
    std::uint64_t last_ack_progress_ms_ = 0;
    std::uint64_t acknowledgement_progress_count_ = 0;
    bool reject_during_poll_ = false;
    std::optional<std::uint8_t> selective_during_poll_;
    std::optional<std::uint8_t> last_information_ack_;
    bool poisoned_ = false;
};

// The console pump holds retransmits, polls and queued frames back while the
// peer is silent (live 2026-11-17: the Watch can stop servicing the link for
// ~40 s mid-exchange and then resume if we stop feeding it); the heartbeat
// keeps logging the silence while the gate is armed.
inline constexpr std::uint64_t kErtmSilenceHoldMs = 5000;

[[nodiscard]] bool ertm_peer_is_silent(std::uint64_t now_ms, std::uint64_t last_inbound_ms,
                                       std::size_t outstanding_count);

}  // namespace aw
