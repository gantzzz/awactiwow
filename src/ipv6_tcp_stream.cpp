#include "aw/ipv6_tcp_stream.hpp"

#include "aw/ipv6_tcp.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

[[nodiscard]] std::uint16_t parse_observed_mss(std::span<const std::uint8_t> options) {
    std::uint16_t observed_mss = kTcpCompanionMss;
    std::size_t i = 0;
    while (i < options.size()) {
        const std::uint8_t kind = options[i];
        if (kind == 0U) {
            break;
        }
        if (kind == 1U) {
            ++i;
            continue;
        }
        if (i + 1U >= options.size()) {
            throw std::invalid_argument("truncated TCP option header");
        }
        const std::uint8_t len = options[i + 1U];
        if (len < 2U || len > options.size() - i) {
            throw std::invalid_argument("invalid TCP option length");
        }
        if (kind == 2U) {
            if (len != 4U) {
                throw std::invalid_argument("invalid TCP MSS option length");
            }
            const std::uint16_t mss = static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(options[i + 2U]) << 8U) |
                static_cast<std::uint16_t>(options[i + 3U]));
            if (mss == 0U) {
                throw std::invalid_argument("TCP MSS option must be non-zero");
            }
            observed_mss = mss;
        }
        i += len;
    }
    return observed_mss;
}

[[nodiscard]] std::vector<std::uint8_t> make_timestamp_option(std::uint32_t tsval,
                                                              std::uint32_t tsecr) {
    return {
        0x01,
        0x01,
        0x08,
        0x0a,
        static_cast<std::uint8_t>((tsval >> 24U) & 0xffU),
        static_cast<std::uint8_t>((tsval >> 16U) & 0xffU),
        static_cast<std::uint8_t>((tsval >> 8U) & 0xffU),
        static_cast<std::uint8_t>(tsval & 0xffU),
        static_cast<std::uint8_t>((tsecr >> 24U) & 0xffU),
        static_cast<std::uint8_t>((tsecr >> 16U) & 0xffU),
        static_cast<std::uint8_t>((tsecr >> 8U) & 0xffU),
        static_cast<std::uint8_t>(tsecr & 0xffU),
    };
}

void update_timestamp_echo(std::vector<std::uint8_t>& options, std::uint32_t tsecr) noexcept {
    std::size_t i = 0;
    while (i < options.size()) {
        const std::uint8_t kind = options[i];
        if (kind == 0U) {
            break;
        }
        if (kind == 1U) {
            ++i;
            continue;
        }
        if (i + 1U >= options.size()) {
            break;
        }
        const std::uint8_t len = options[i + 1U];
        if (len < 2U || len > options.size() - i) {
            break;
        }
        if (kind == 8U && len == 10U) {
            options[i + 6U] = static_cast<std::uint8_t>((tsecr >> 24U) & 0xffU);
            options[i + 7U] = static_cast<std::uint8_t>((tsecr >> 16U) & 0xffU);
            options[i + 8U] = static_cast<std::uint8_t>((tsecr >> 8U) & 0xffU);
            options[i + 9U] = static_cast<std::uint8_t>(tsecr & 0xffU);
            return;
        }
        i += len;
    }
}

[[nodiscard]] bool is_open_or_closing(TcpState state) noexcept {
    return state == TcpState::established || state == TcpState::fin_wait_1 ||
           state == TcpState::fin_wait_2 || state == TcpState::close_wait;
}

}  // namespace

TcpStream::TcpStream(std::span<const std::uint8_t, 16> local, std::span<const std::uint8_t, 16> remote,
                     std::uint16_t local_port, std::uint16_t remote_port,
                     std::uint32_t initial_send_sequence)
    : local_port_(local_port),
      remote_port_(remote_port),
      initial_send_sequence_(initial_send_sequence),
      send_unacknowledged_(initial_send_sequence),
      send_next_(initial_send_sequence) {
    if (local_port == 0U || remote_port == 0U) {
        throw std::invalid_argument("TcpStream ports must be non-zero");
    }
    std::copy(local.begin(), local.end(), local_.begin());
    std::copy(remote.begin(), remote.end(), remote_.begin());
}

TcpStream TcpStream::active(std::span<const std::uint8_t, 16> local, std::span<const std::uint8_t, 16> remote,
                            std::uint16_t local_port, std::uint16_t remote_port,
                            std::uint32_t initial_send_sequence) {
    return TcpStream(local, remote, local_port, remote_port, initial_send_sequence);
}

TcpStream TcpStream::established(std::span<const std::uint8_t, 16> local,
                                 std::span<const std::uint8_t, 16> remote, std::uint16_t local_port,
                                 std::uint16_t remote_port, std::uint32_t initial_send_sequence,
                                 std::uint32_t initial_receive_sequence) {
    TcpStream stream(local, remote, local_port, remote_port, initial_send_sequence);
    stream.receive_next_ = initial_receive_sequence;
    stream.started_ = true;
    stream.state_ = TcpState::established;
    return stream;
}

std::vector<std::uint8_t> TcpStream::encode(std::uint32_t sequence, std::uint32_t acknowledgement,
                                            std::uint16_t flags, std::span<const std::uint8_t> options,
                                            std::span<const std::uint8_t> payload) const {
    if (options.empty() && timestamps_) {
        const auto ts_opts = make_timestamp_option(0U, peer_timestamp_);
        return encode_ipv6_tcp(local_, remote_, local_port_, remote_port_, sequence, acknowledgement, flags,
                               kTcpReceiveWindow, 0U, ts_opts, payload);
    }
    return encode_ipv6_tcp(local_, remote_, local_port_, remote_port_, sequence, acknowledgement, flags,
                           kTcpReceiveWindow, 0U, options, payload);
}

std::vector<std::uint8_t> TcpStream::encode_ack() const {
    const std::uint32_t seq = outstanding_.empty() ? send_next_ : send_unacknowledged_;
    return encode(seq, receive_next_, kTcpAck, {}, {});
}

bool TcpStream::sequence_already_delivered(std::uint32_t sequence) const {
    const std::uint32_t behind = receive_next_ - sequence;
    return behind > 0U && behind < 0x80000000U;
}

void TcpStream::observe(const Ipv6TcpSegment& segment) {
    peer_window_ = segment.window;
    const std::uint16_t mss = parse_observed_mss(segment.options);
    peer_mss_ = std::min<std::uint16_t>(mss, kTcpCompanionMss);
    const auto peer_opts = parse_tcp_peer_options(segment.options);
    if (peer_opts.timestamp.has_value()) {
        timestamps_ = true;
        peer_timestamp_ = *peer_opts.timestamp;
    }
}

void TcpStream::acknowledge(std::uint32_t acknowledgement) {
    const std::uint32_t in_flight = send_next_ - send_unacknowledged_;
    const std::uint32_t advance = acknowledgement - send_unacknowledged_;
    if (advance == 0U || advance > in_flight) {
        return;
    }

    const std::uint32_t old_una = send_unacknowledged_;
    send_unacknowledged_ = acknowledgement;
    std::erase_if(outstanding_, [old_una, advance](const Retained& item) {
        return (item.end - old_una) <= advance;
    });
}

std::vector<std::uint8_t> TcpStream::refresh(std::span<const std::uint8_t> packet) const {
    auto seg = decode_ipv6_tcp(packet, false);
    if (timestamps_ && !seg.options.empty()) {
        update_timestamp_echo(seg.options, peer_timestamp_);
    }
    return encode(seg.sequence, receive_next_, seg.flags, seg.options, seg.payload);
}

void TcpStream::maybe_fast_retransmit(std::vector<std::vector<std::uint8_t>>& outbound) {
    if (!payload_fast_retransmit_enabled_ || outstanding_.empty()) {
        return;
    }
    ++behind_window_retransmit_tick_;
    if (behind_window_retransmit_tick_ >= 2 &&
        (behind_window_retransmit_tick_ - 2) % 3 == 0) {
        outbound.push_back(refresh(outstanding_.front().packet));
    }
}

std::vector<std::vector<std::uint8_t>> TcpStream::flush_send_queue() {
    std::vector<std::vector<std::uint8_t>> outbound;
    while (!send_queue_.empty()) {
        const std::uint32_t in_flight = send_next_ - send_unacknowledged_;
        if (in_flight >= peer_window_ || peer_mss_ == 0U) {
            break;
        }
        const std::size_t window_avail = static_cast<std::size_t>(peer_window_ - in_flight);
        const std::size_t chunk_len =
            std::min({send_queue_.size(), window_avail, static_cast<std::size_t>(peer_mss_)});
        if (chunk_len == 0U) {
            break;
        }
        auto pkt = encode(send_next_, receive_next_, kTcpAck | kTcpPsh, {},
                          std::span<const std::uint8_t>(send_queue_.data(), chunk_len));
        send_next_ += static_cast<std::uint32_t>(chunk_len);
        outstanding_.push_back(Retained{send_next_, pkt});
        outbound.push_back(std::move(pkt));
        send_queue_.erase(send_queue_.begin(),
                          send_queue_.begin() + static_cast<std::ptrdiff_t>(chunk_len));
    }
    return outbound;
}

std::vector<std::uint8_t> TcpStream::start_active_open() {
    if (started_ || state_ != TcpState::closed) {
        throw std::invalid_argument("TcpStream active open requires closed unstarted stream");
    }
    started_ = true;
    state_ = TcpState::syn_sent;
    const TcpPeerOptions companion_opts{
        .window_scale = 5,
        .sack_permitted = true,
        .timestamp = 0U,
    };
    const auto opts = encode_tcp_syn_ack_options(kTcpCompanionMss, companion_opts, 0U);
    auto syn = encode(initial_send_sequence_, 0U, kTcpSyn, opts, {});
    send_next_ = initial_send_sequence_ + 1U;
    return syn;
}

std::vector<std::vector<std::uint8_t>> TcpStream::send(std::span<const std::uint8_t> bytes) {
    if (state_ != TcpState::established) {
        throw std::invalid_argument("TcpStream::send requires established state");
    }
    send_queue_.insert(send_queue_.end(), bytes.begin(), bytes.end());
    return flush_send_queue();
}

std::vector<std::vector<std::uint8_t>> TcpStream::retransmit_outstanding() const {
    std::vector<std::vector<std::uint8_t>> packets;
    const std::size_t count = std::min<std::size_t>(outstanding_.size(), 4U);
    packets.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        packets.push_back(refresh(outstanding_[i].packet));
    }
    return packets;
}

std::vector<std::uint8_t> TcpStream::close_output() {
    if (state_ != TcpState::established && state_ != TcpState::close_wait) {
        throw std::invalid_argument("TcpStream::close_output requires established or close_wait state");
    }
    auto fin = encode(send_next_, receive_next_, kTcpFin | kTcpAck, {}, {});
    send_next_ += 1U;
    outstanding_.push_back(Retained{send_next_, fin});
    state_ = (state_ == TcpState::established) ? TcpState::fin_wait_1 : TcpState::closed;
    return fin;
}

TcpInbound TcpStream::accept(std::span<const std::uint8_t> packet) {
    if (!started_ || state_ == TcpState::closed) {
        throw std::invalid_argument("TcpStream is closed");
    }

    const Ipv6TcpSegment seg = decode_ipv6_tcp(packet, false);
    if (seg.source != remote_ || seg.destination != local_ ||
        seg.source_port != remote_port_ || seg.destination_port != local_port_) {
        throw std::invalid_argument("TCP segment does not match stream 4-tuple");
    }
    if ((seg.flags & kTcpRst) != 0U) {
        throw std::invalid_argument("TCP segment carries RST");
    }

    TcpInbound inbound{};

    if (state_ == TcpState::syn_sent) {
        if ((seg.flags & (kTcpSyn | kTcpAck)) != (kTcpSyn | kTcpAck)) {
            throw std::invalid_argument("expected SYN|ACK in syn_sent state");
        }
        if (seg.acknowledgement != send_next_) {
            throw std::invalid_argument("unexpected SYN|ACK acknowledgement number");
        }
        observe(seg);
        acknowledge(seg.acknowledgement);
        receive_next_ = seg.sequence + 1U + static_cast<std::uint32_t>(seg.payload.size());
        state_ = TcpState::established;
        inbound.outbound.push_back(encode_ack());
    } else if (state_ == TcpState::syn_received) {
        if ((seg.flags & kTcpSyn) != 0U) {
            const std::uint32_t expected_syn_seq =
                receive_next_ - 1U - static_cast<std::uint32_t>(seg.payload.size());
            if (seg.sequence != expected_syn_seq || seg.payload != pending_fast_open_payload_) {
                throw std::invalid_argument("retransmitted SYN does not match initial SYN");
            }
            observe(seg);
            if ((seg.flags & kTcpAck) == 0U) {
                inbound.outbound = retransmit_outstanding();
                inbound.state = state_;
                return inbound;
            }
            if (seg.acknowledgement != send_next_) {
                throw std::invalid_argument("unexpected ACK in SYN|ACK during syn_received");
            }
            acknowledge(seg.acknowledgement);
            state_ = TcpState::established;
            inbound.delivered = std::move(pending_fast_open_payload_);
            pending_fast_open_payload_.clear();
            inbound.outbound.push_back(encode_ack());
        } else {
            if ((seg.flags & kTcpAck) == 0U) {
                throw std::invalid_argument("expected ACK in syn_received state");
            }
            observe(seg);
            if (seg.sequence != receive_next_) {
                inbound.outbound.push_back(encode_ack());
                inbound.state = state_;
                return inbound;
            }
            if (seg.acknowledgement != send_next_) {
                throw std::invalid_argument("unexpected ACK number in syn_received state");
            }
            acknowledge(seg.acknowledgement);
            state_ = TcpState::established;
            inbound.delivered = std::move(pending_fast_open_payload_);
            pending_fast_open_payload_.clear();
            inbound.delivered.insert(inbound.delivered.end(), seg.payload.begin(), seg.payload.end());
            const bool fin = (seg.flags & kTcpFin) != 0U;
            receive_next_ += static_cast<std::uint32_t>(seg.payload.size()) + (fin ? 1U : 0U);
            if (fin) {
                state_ = TcpState::close_wait;
            }
            inbound.outbound.push_back(encode_ack());
        }
    } else if (is_open_or_closing(state_)) {
        if ((seg.flags & kTcpSyn) != 0U) {
            if ((seg.flags & kTcpAck) == 0U) {
                throw std::invalid_argument("unexpected bare SYN on established stream");
            }
            inbound.outbound.push_back(encode_ack());
            inbound.state = state_;
            return inbound;
        }
        if ((seg.flags & kTcpAck) == 0U) {
            throw std::invalid_argument("expected ACK on established TCP stream");
        }

        observe(seg);
        const std::uint32_t old_una = send_unacknowledged_;
        const bool had_outstanding = !outstanding_.empty();
        acknowledge(seg.acknowledgement);
        const bool ack_advanced = (send_unacknowledged_ != old_una);
        const bool fin = (seg.flags & kTcpFin) != 0U;
        const bool duplicate_ack = !ack_advanced && had_outstanding && seg.payload.empty() && !fin;
        bool fin_accepted = false;

        if (seg.sequence == receive_next_) {
            if (!duplicate_ack) {
                behind_window_retransmit_tick_ = 0;
            }
            inbound.delivered = seg.payload;
            receive_next_ += static_cast<std::uint32_t>(seg.payload.size()) + (fin ? 1U : 0U);
            fin_accepted = fin;
            if (!seg.payload.empty() || fin) {
                inbound.outbound.push_back(encode_ack());
            } else if (duplicate_ack && !outstanding_.empty()) {
                maybe_fast_retransmit(inbound.outbound);
            }
            if (state_ == TcpState::established && fin_accepted) {
                state_ = TcpState::close_wait;
            }
        } else {
            const std::uint32_t behind = receive_next_ - seg.sequence;
            if (sequence_already_delivered(seg.sequence) && behind < seg.payload.size()) {
                behind_window_retransmit_tick_ = 0;
                inbound.delivered.assign(seg.payload.begin() + static_cast<std::ptrdiff_t>(behind),
                                         seg.payload.end());
                receive_next_ += static_cast<std::uint32_t>(inbound.delivered.size()) + (fin ? 1U : 0U);
                fin_accepted = fin;
                inbound.outbound.push_back(encode_ack());
                if (state_ == TcpState::established && fin_accepted) {
                    state_ = TcpState::close_wait;
                }
            } else {
                inbound.outbound.push_back(encode_ack());
                if (behind > 0U && behind <= 65535U) {
                    maybe_fast_retransmit(inbound.outbound);
                }
            }
        }

        if (state_ == TcpState::fin_wait_1 && send_unacknowledged_ == send_next_) {
            state_ = fin_accepted ? TcpState::time_wait : TcpState::fin_wait_2;
        } else if (state_ == TcpState::fin_wait_2 && fin_accepted) {
            state_ = TcpState::time_wait;
        }
    } else if (state_ == TcpState::time_wait) {
        if ((seg.flags & kTcpAck) == 0U) {
            throw std::invalid_argument("expected ACK in time_wait state");
        }
        if ((seg.flags & kTcpFin) != 0U) {
            inbound.outbound.push_back(encode_ack());
        }
    }

    if (is_open_or_closing(state_)) {
        auto flushed = flush_send_queue();
        inbound.outbound.insert(inbound.outbound.end(), std::make_move_iterator(flushed.begin()),
                                std::make_move_iterator(flushed.end()));
    }

    inbound.state = state_;
    return inbound;
}

TcpPassiveOpen accept_tcp_passive(std::span<const std::uint8_t> syn, std::uint32_t initial_send_sequence) {
    const Ipv6TcpSegment seg = decode_ipv6_tcp(syn, false);
    if ((seg.flags & kTcpSyn) == 0U ||
        (seg.flags & (kTcpAck | kTcpRst | kTcpFin | kTcpUrg)) != 0U) {
        throw std::invalid_argument("passive TCP open requires a pure SYN segment");
    }

    TcpStream stream(seg.destination, seg.source, seg.destination_port, seg.source_port,
                     initial_send_sequence);
    stream.started_ = true;
    stream.state_ = TcpState::syn_received;
    stream.observe(seg);
    stream.receive_next_ = seg.sequence + 1U + static_cast<std::uint32_t>(seg.payload.size());
    stream.send_next_ = initial_send_sequence + 1U;
    stream.pending_fast_open_payload_ = seg.payload;

    const auto peer_opts = parse_tcp_peer_options(seg.options);
    const auto syn_ack_opts = encode_tcp_syn_ack_options(kTcpCompanionMss, peer_opts, 0U);
    auto syn_ack = stream.encode(initial_send_sequence, stream.receive_next_, kTcpSyn | kTcpAck,
                                 syn_ack_opts, {});
    stream.outstanding_.push_back(TcpStream::Retained{stream.send_next_, syn_ack});

    return TcpPassiveOpen{std::move(stream), std::move(syn_ack)};
}

}  // namespace aw
