#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace aw {

inline constexpr std::uint16_t kTcpCompanionMss = 1200;
inline constexpr std::uint16_t kTcpReceiveWindow = 65535;

enum class TcpState { closed, syn_sent, syn_received, established, fin_wait_1, fin_wait_2, close_wait, time_wait };

struct TcpPassiveOpen;

struct TcpInbound {
    TcpState state = TcpState::closed;
    std::vector<std::vector<std::uint8_t>> outbound;
    std::vector<std::uint8_t> delivered;
};

// IPv6 TCP through the handshake, in-order data, retransmission, and one-sided FIN.
// TCP Fast Open is not implemented.
class TcpStream {
public:
    [[nodiscard]] static TcpStream active(std::span<const std::uint8_t, 16> local, std::span<const std::uint8_t, 16> remote,
                                          std::uint16_t local_port, std::uint16_t remote_port,
                                          std::uint32_t initial_send_sequence);
    [[nodiscard]] static TcpStream established(std::span<const std::uint8_t, 16> local, std::span<const std::uint8_t, 16> remote,
                                               std::uint16_t local_port, std::uint16_t remote_port,
                                               std::uint32_t initial_send_sequence, std::uint32_t initial_receive_sequence);

    [[nodiscard]] std::vector<std::uint8_t> start_active_open();
    [[nodiscard]] TcpInbound accept(std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> send(std::span<const std::uint8_t> bytes);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> retransmit_outstanding() const;
    [[nodiscard]] std::vector<std::uint8_t> close_output();

    // The Watch re-ACKs and re-sends aggressively behind a live ERTM window.
    // Fast retransmit mints new I-frames, so the caller can pause it while
    // the link is being paced (reference setPayloadFastRetransmitEnabled).
    void set_payload_fast_retransmit_enabled(bool enabled) { payload_fast_retransmit_enabled_ = enabled; }

    [[nodiscard]] TcpState state() const { return state_; }
    [[nodiscard]] std::uint32_t send_next() const { return send_next_; }
    [[nodiscard]] std::uint32_t send_unacknowledged() const { return send_unacknowledged_; }
    [[nodiscard]] std::uint16_t local_port() const { return local_port_; }
    [[nodiscard]] std::uint16_t remote_port() const { return remote_port_; }

private:
    friend TcpPassiveOpen accept_tcp_passive(std::span<const std::uint8_t> syn, std::uint32_t initial_send_sequence);
    TcpStream(std::span<const std::uint8_t, 16> local, std::span<const std::uint8_t, 16> remote, std::uint16_t local_port,
              std::uint16_t remote_port, std::uint32_t initial_send_sequence);

    [[nodiscard]] std::vector<std::uint8_t> encode(std::uint32_t sequence, std::uint32_t acknowledgement, std::uint16_t flags,
                                                   std::span<const std::uint8_t> options, std::span<const std::uint8_t> payload) const;
    // While any payload is unacked, SND.NXT is already past the Watch RCV.NXT;
    // an empty ACK carrying SND.NXT is a future segment the Watch ignores.
    [[nodiscard]] std::vector<std::uint8_t> encode_ack() const;
    [[nodiscard]] bool sequence_already_delivered(std::uint32_t sequence) const;
    void maybe_fast_retransmit(std::vector<std::vector<std::uint8_t>>& outbound);
    void observe(const struct Ipv6TcpSegment& segment);
    void acknowledge(std::uint32_t acknowledgement);
    [[nodiscard]] std::vector<std::uint8_t> refresh(std::span<const std::uint8_t> packet) const;
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> flush_send_queue();

    struct Retained {
        std::uint32_t end = 0;
        std::vector<std::uint8_t> packet;
    };

    std::array<std::uint8_t, 16> local_{};
    std::array<std::uint8_t, 16> remote_{};
    std::uint16_t local_port_ = 0;
    std::uint16_t remote_port_ = 0;
    std::uint32_t initial_send_sequence_ = 0;
    std::uint32_t send_unacknowledged_ = 0;
    std::uint32_t send_next_ = 0;
    std::uint32_t receive_next_ = 0;
    std::uint16_t peer_window_ = kTcpReceiveWindow;
    std::uint16_t peer_mss_ = kTcpCompanionMss;
    bool timestamps_ = false;
    std::uint32_t peer_timestamp_ = 0;
    bool started_ = false;
    bool payload_fast_retransmit_enabled_ = true;
    int behind_window_retransmit_tick_ = 0;
    // TCP Fast Open payload carried by the peer SYN, delivered on the final ACK.
    std::vector<std::uint8_t> pending_fast_open_payload_;
    TcpState state_ = TcpState::closed;
    std::vector<Retained> outstanding_;
    std::vector<std::uint8_t> send_queue_;
};

struct TcpPassiveOpen {
    TcpStream stream;
    std::vector<std::uint8_t> syn_ack;
};

[[nodiscard]] TcpPassiveOpen accept_tcp_passive(std::span<const std::uint8_t> syn, std::uint32_t initial_send_sequence);

}  // namespace aw
