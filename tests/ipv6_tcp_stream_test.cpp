#include "aw/ids_control.hpp"
#include "aw/ipv6_tcp.hpp"
#include "aw/ipv6_tcp_stream.hpp"

#include <algorithm>

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
std::array<std::uint8_t, 16> address(std::uint8_t host) {
    return {0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0c, host, 0x11, 0x12, 0x13, 0x14, 0x15};
}
}  // namespace

int main() {
    const auto android = address(0x10);
    const auto watch = address(0x20);
    auto client = aw::TcpStream::active(android, watch, 49152, aw::kIdsControlPort, 0xfffffff0U);
    const auto syn = client.start_active_open();
    auto passive = aw::accept_tcp_passive(syn, 0x11223344U);
    const auto opened = client.accept(passive.syn_ack);
    check(opened.state == aw::TcpState::established && opened.outbound.size() == 1 && opened.delivered.empty(),
          "the active open becomes established on SYN-ACK");
    const auto accepted = passive.stream.accept(opened.outbound[0]);
    check(accepted.state == aw::TcpState::established && accepted.outbound.size() <= 1,
          "the passive open becomes established on the final ACK");

    std::vector<std::uint8_t> application(2500);
    for (std::size_t index = 0; index < application.size(); ++index) application[index] = static_cast<std::uint8_t>(0x20 + index);
    const auto data = client.send(application);
    check(data.size() == 3, "2500 bytes split across the 1200-byte companion MSS");
    std::vector<std::uint8_t> delivered;
    for (const auto& packet : data) {
        const auto inbound = passive.stream.accept(packet);
        check(inbound.outbound.size() == 1, "each in-order data segment gets one acknowledgement");
        delivered.insert(delivered.end(), inbound.delivered.begin(), inbound.delivered.end());
        const auto acked = client.accept(inbound.outbound[0]);
        check(acked.delivered.empty(), "a pure acknowledgement delivers no bytes");
    }
    check(delivered == application && client.send_next() == client.send_unacknowledged() &&
              client.retransmit_outstanding().empty(),
          "the transferred bytes arrive in order and leave nothing unacknowledged");

    auto held = aw::TcpStream::established(android, watch, 49152, aw::kIdsControlPort, 1000, 7000);
    auto stamp = [](std::uint8_t value) {
        std::vector<std::uint8_t> options(12);
        options[0] = 1;
        options[1] = 1;
        options[2] = 8;
        options[3] = 10;
        options[7] = value;
        return options;
    };
    const auto first_ack = aw::encode_ipv6_tcp(watch, android, aw::kIdsControlPort, 49152, 7000, 1000, aw::kTcpAck, 4096, 0,
                                               stamp(11), {});
    (void)held.accept(first_ack);
    const std::uint8_t bytes[] = {1, 2, 3};
    const auto original = held.send(bytes).at(0);
    const auto second_ack = aw::encode_ipv6_tcp(watch, android, aw::kIdsControlPort, 49152, 7000, 1000, aw::kTcpAck, 4096, 0,
                                                stamp(22), {});
    (void)held.accept(second_ack);
    const auto replay = held.retransmit_outstanding();
    const auto before = aw::decode_ipv6_tcp(original);
    const auto after = aw::decode_ipv6_tcp(replay.at(0));
    check(replay.size() == 1 && before.sequence == after.sequence && before.payload == after.payload &&
              before.options.size() >= 12 && after.options.size() >= 12 && before.options[11] == 11 && after.options[11] == 22,
          "retransmission keeps the payload and refreshes the timestamp echo");

    // A send larger than the peer window queues the remainder; the next
    // window update releases it (live: the 8.3 KiB phone snapshot stalled).
    auto windowed = aw::TcpStream::established(android, watch, 49152, aw::kIdsControlPort, 1000, 7000);
    (void)windowed.accept(aw::encode_ipv6_tcp(watch, android, aw::kIdsControlPort, 49152, 7000, 1000, aw::kTcpAck,
                                              1500, 0, {}, {}));
    std::vector<std::uint8_t> bulk(5000);
    for (std::size_t index = 0; index < bulk.size(); ++index) bulk[index] = static_cast<std::uint8_t>(index);
    const auto first_wave = windowed.send(bulk);
    std::vector<std::uint8_t> gathered;
    for (const auto& packet : first_wave) {
        const auto segment = aw::decode_ipv6_tcp(packet);
        gathered.insert(gathered.end(), segment.payload.begin(), segment.payload.end());
    }
    check(gathered.size() == 1500, "a send beyond the peer window emits only the window");
    const auto reopened = windowed.accept(aw::encode_ipv6_tcp(watch, android, aw::kIdsControlPort, 49152, 7000, 2500,
                                                              aw::kTcpAck, 8000, 0, {}, {}));
    for (const auto& packet : reopened.outbound) {
        const auto segment = aw::decode_ipv6_tcp(packet);
        gathered.insert(gathered.end(), segment.payload.begin(), segment.payload.end());
    }
    check(gathered == bulk, "the queued remainder is released when the window reopens");

    auto closing = aw::TcpStream::established(android, watch, 49152, aw::kIdsControlPort, 1000, 7000);
    auto peer = aw::TcpStream::established(watch, android, aw::kIdsControlPort, 49152, 7000, 1000);
    const auto fin = closing.close_output();
    const auto closed = peer.accept(fin);
    const auto finished = closing.accept(closed.outbound.at(0));
    check(peer.state() == aw::TcpState::close_wait && finished.state == aw::TcpState::fin_wait_2 &&
              closing.retransmit_outstanding().empty(),
          "a FIN moves the peer to close-wait and the sender to fin-wait-2");
    const auto peer_fin = peer.close_output();
    const auto peer_fin_seg = aw::decode_ipv6_tcp(peer_fin);
    const auto time_wait = closing.accept(peer_fin);
    check(peer.state() == aw::TcpState::closed && (peer_fin_seg.flags & (aw::kTcpFin | aw::kTcpAck)) == (aw::kTcpFin | aw::kTcpAck) &&
              time_wait.state == aw::TcpState::time_wait && time_wait.outbound.size() == 1,
          "close_output from close_wait emits FIN|ACK, closes the peer, and moves fin_wait_2 to time_wait");

    // Live E6: ten behind-window Class-C segments were dropped without a single
    // ACK and the Watch TCP stack stopped. Any duplicate or future segment must
    // be acknowledged with SND.UNA while payload is still unacked.
    {
        auto receiver = aw::TcpStream::established(watch, android, aw::kIdsDataPort, 49152, 7000, 9000);
        auto sender = aw::TcpStream::established(android, watch, 49152, aw::kIdsDataPort, 9000, 7000);
        const std::vector<std::uint8_t> payload(120, 0x5a);
        const auto sent = sender.send(payload);
        check(sent.size() == 1, "one data segment leaves the sender");
        const auto delivered = receiver.accept(sent.front());
        check(delivered.delivered == payload && delivered.outbound.size() == 1,
              "in-order data is delivered and acknowledged");
        const auto replay = receiver.accept(sent.front());
        check(replay.outbound.size() == 1 && replay.delivered.empty(),
              "a duplicate segment is still acknowledged");
        const auto behind = receiver.accept(aw::encode_ipv6_tcp(android, watch, 49152, aw::kIdsDataPort, 6999, 9000,
                                                               aw::kTcpAck, 4096, 0, {}, payload));
        check(behind.outbound.size() == 1 && behind.delivered.empty(),
              "a behind-window segment is acknowledged, not dropped");
        const auto future = receiver.accept(aw::encode_ipv6_tcp(android, watch, 49152, aw::kIdsDataPort, 20000, 9000,
                                                               aw::kTcpAck, 4096, 0, {}, payload));
        check(future.outbound.size() == 1 && future.delivered.empty(),
              "an out-of-order segment is acknowledged, not dropped");
        const auto retransmit = receiver.accept(sent.front());
        check(retransmit.outbound.size() == 1,
              "a repeated replay keeps acknowledging the duplicate");
    }

    // Fast retransmit belongs to the side that holds unacked payload: the
    // second behind-window replay of the peer's old bytes re-sends our oldest
    // unacknowledged segment instead of waiting for the 1.7 s RTO.
    {
        auto fast = aw::TcpStream::established(watch, android, aw::kIdsDataPort, 49152, 500, 9000);
        const std::vector<std::uint8_t> held_payload(60, 0x33);
        check(fast.send(held_payload).size() == 1, "the fast-retransmit stream holds one unacked segment");
        const auto old_segment =
            aw::encode_ipv6_tcp(android, watch, 49152, aw::kIdsDataPort, 8000, 500, aw::kTcpAck, 4096, 0, {}, {});
        const auto first_replay = fast.accept(old_segment);
        const auto second_replay = fast.accept(old_segment);
        check(first_replay.outbound.size() == 1 && second_replay.outbound.size() == 2,
              "the second behind-window replay retransmits the unacked segment");
    }

    // A Watch that lost the SYN-ACK replays the SYN; the same segment must be
    // answered again instead of throwing the handshake away.
    {
        auto client2 = aw::TcpStream::active(android, watch, 49155, aw::kIdsDataPort, 0x11112222U);
        const auto syn2 = client2.start_active_open();
        auto passive2 = aw::accept_tcp_passive(syn2, 0x33334444U);
        const auto replayed = passive2.stream.accept(syn2);
        check(replayed.state == aw::TcpState::syn_received && replayed.outbound.size() == 1,
              "a replayed SYN is answered with the retained SYN-ACK");
        const auto finished_handshake = client2.accept(passive2.syn_ack);
        const auto established2 = passive2.stream.accept(finished_handshake.outbound.at(0));
        check(established2.state == aw::TcpState::established,
              "the handshake still completes after a replayed SYN");
    }

    // Regression: active-open SYN carries full companion TCP options (MSS, WScale=5,
    // SACK Permitted, Timestamps TSval=0/TSecr=0) and is not retained in outstanding_.
    {
        auto active_client = aw::TcpStream::active(android, watch, 49160, aw::kIdsControlPort, 0x22223333U);
        const auto syn = active_client.start_active_open();
        check(active_client.retransmit_outstanding().empty(),
              "active-open SYN is not retained in the payload retransmission buffer");
        const auto syn_seg = aw::decode_ipv6_tcp(syn);
        const auto syn_opts = aw::parse_tcp_peer_options(syn_seg.options);
        check(syn_seg.options.size() >= 20 && syn_seg.options[0] == 0x02 && syn_seg.options[1] == 0x04 &&
                  syn_seg.options[2] == 0x04 && syn_seg.options[3] == 0xb0,
              "active-open SYN advertises companion MSS=1200");
        check(syn_opts.window_scale == 5 && syn_opts.sack_permitted && syn_opts.timestamp == 0U,
              "active-open SYN includes Window Scale=5, SACK Permitted, and Timestamps(0,0)");
    }

    // Regression: observe() rejects malformed options / MSS=0, resets peer_mss_ to
    // kTcpCompanionMss when MSS is omitted, and syn_sent does not surface SYN|ACK payload.
    {
        auto reject_opts = [&](std::vector<std::uint8_t> opts) {
            auto s = aw::TcpStream::established(android, watch, 49161, aw::kIdsControlPort, 100, 200);
            const auto pkt =
                aw::encode_ipv6_tcp(watch, android, aw::kIdsControlPort, 49161, 200, 100, aw::kTcpAck, 4096, 0, opts, {});
            try {
                (void)s.accept(pkt);
                return false;
            } catch (const std::invalid_argument&) {
                return true;
            }
        };
        check(reject_opts({0x02, 0x04, 0x00, 0x00}), "observe() rejects MSS=0");
        check(reject_opts({0x02, 0x03, 0x04, 0x00}), "observe() rejects invalid MSS option length");
        check(reject_opts({0x08, 0x01, 0x01, 0x01}), "observe() rejects option length < 2");
        check(reject_opts({0x01, 0x01, 0x01, 0x08}), "observe() rejects truncated option header");

        // Omitting MSS resets peer_mss_ to kTcpCompanionMss.
        auto mss_stream = aw::TcpStream::established(android, watch, 49162, aw::kIdsControlPort, 100, 200);
        (void)mss_stream.accept(aw::encode_ipv6_tcp(watch, android, aw::kIdsControlPort, 49162, 200, 100,
                                                    aw::kTcpAck, 4096, 0, aw::encode_tcp_mss_option(400), {}));
        check(mss_stream.send(std::vector<std::uint8_t>(1000, 0x11)).size() == 3,
              "peer MSS=400 splits 1000 bytes into 3 segments");
        const std::vector<std::uint8_t> sack_only{0x04, 0x02, 0x01, 0x01};
        (void)mss_stream.accept(aw::encode_ipv6_tcp(watch, android, aw::kIdsControlPort, 49162, 200, 1100,
                                                    aw::kTcpAck, 4096, 0, sack_only, {}));
        check(mss_stream.send(std::vector<std::uint8_t>(1300, 0x22)).size() == 2,
              "omitting MSS in later options resets peer_mss_ to kTcpCompanionMss");

        // syn_sent advances receive_next_ past SYN|ACK payload without surfacing it in delivered.
        auto syn_payload_client = aw::TcpStream::active(android, watch, 49163, aw::kIdsControlPort, 5000);
        (void)syn_payload_client.start_active_open();
        const std::vector<std::uint8_t> syn_ack_payload{'h', 'i'};
        const auto syn_ack_with_data = aw::encode_ipv6_tcp(
            watch, android, aw::kIdsControlPort, 49163, 8000, 5001, aw::kTcpSyn | aw::kTcpAck, 4096, 0, {},
            syn_ack_payload);
        const auto opened_with_data = syn_payload_client.accept(syn_ack_with_data);
        check(opened_with_data.state == aw::TcpState::established && opened_with_data.delivered.empty() &&
                  opened_with_data.outbound.size() == 1,
              "syn_sent does not surface SYN|ACK payload in delivered");
        const auto final_ack_seg = aw::decode_ipv6_tcp(opened_with_data.outbound[0]);
        check(final_ack_seg.acknowledgement == 8003U,
              "syn_sent advances receive_next_ past SYN|ACK sequence + payload");
    }

    if (failures == 0) std::cout << "ipv6 tcp stream ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
