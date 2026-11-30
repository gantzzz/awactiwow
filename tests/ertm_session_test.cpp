#include "aw/ertm_session.hpp"
#include "aw/framing.hpp"

#include <cstdint>
#include <cstdlib>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
constexpr std::uint16_t local = 0x40;
constexpr std::uint16_t remote = 0x41;
int failures = 0;
void check(bool ok, std::string_view name) { if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; } }
template <typename Callback> void rejects(Callback callback, std::string_view name) {
    try { callback(); check(false, name); } catch (const std::exception&) {}
}
Bytes supervisory(std::uint8_t function, std::uint8_t req, bool poll = false, bool final = false) {
    return aw::encode_l2cap_ertm_supervisory(local, function, req, poll, final, false);
}
void send_count(aw::ErtmSession& session, int n) {
    for (int i = 0; i < n; ++i) (void)session.send_information(Bytes{static_cast<std::uint8_t>(i)});
}
}  // namespace

int main() {
    {
        aw::ErtmSession session(local, remote, true);
        const auto sent = session.send_information(Bytes{0x11});
        check(aw::decode_l2cap_ertm_frame(remote, sent, true).tx_sequence == 0, "tx 0");
        (void)session.accept(aw::encode_l2cap_ertm_receiver_ready(local, 1, false, true));
        check(session.outstanding_count() == 0 && session.expected_remote_tx_sequence() == 0, "ACK affects only send window");
        check(session.acknowledgement_progress_count() == 1, "a cumulative ACK advances the progress counter");
        const auto incoming = aw::encode_l2cap_ertm_information_frame(local, 0, 1, Bytes{0xaa}, true);
        auto result = session.accept(incoming);
        check(result.delivered_sdu == std::vector<Bytes>{Bytes{0xaa}} && result.acknowledgement_recommended, "in-order delivery");
        result = session.accept(incoming);
        check(result.delivered_sdu.empty() && result.outbound_frames.size() == 1, "duplicate not redelivered");
        check(aw::decode_l2cap_ertm_frame(remote, result.outbound_frames[0], true).request_sequence == 1, "duplicate ack CID");
        const auto ahead = aw::encode_l2cap_ertm_information_frame(local, 2, 1, Bytes{0xcc}, true);
        result = session.accept(ahead);
        check(result.delivered_sdu.empty() && result.outbound_frames.size() == 1, "out of order generates control");
        check(aw::decode_l2cap_ertm_frame(remote, result.outbound_frames[0], true).supervisory_function == 1, "out of order generates REJ");
        auto malformed = incoming;
        malformed.back() ^= 1;
        rejects([&] { (void)session.accept(malformed); }, "bad FCS rejected");
        check(session.poisoned(), "bad FCS poisons session");
    }
    {
        aw::ErtmSession session(local, remote, false);
        send_count(session, 2);
        const auto poll = aw::decode_l2cap_ertm_frame(remote, session.build_receiver_ready_poll(), false);
        check(poll.poll && !poll.final_bit && session.transmit_blocked(), "poll marks pending final");
        rejects([&] { (void)session.send_information(Bytes{1}); }, "poll blocks new frames");
        (void)session.accept(supervisory(0, 1));
        check(session.outstanding_count() == 1 && session.transmit_blocked(), "ordinary RR does not resolve poll");
        const auto final = session.accept(supervisory(0, 1, false, true));
        check(!session.transmit_blocked() && final.outbound_frames.size() == 1, "solicited final replays remaining");
        check(aw::decode_l2cap_ertm_frame(remote, final.outbound_frames[0], false).tx_sequence == 1, "final replay sequence");
    }
    {
        aw::ErtmSession session(local, remote, false);
        send_count(session, 8);
        auto selected = session.accept(supervisory(3, 5, true));
        check(session.outstanding_count() == 3 && selected.outbound_frames.size() == 2, "SREJ poll retires prefix");
        check(aw::decode_l2cap_ertm_frame(remote, selected.outbound_frames[0], false).tx_sequence == 5, "SREJ retransmits named frame");
        const auto final = aw::decode_l2cap_ertm_frame(remote, selected.outbound_frames[1], false);
        check(final.supervisory && final.final_bit && !final.poll, "SREJ poll answered final");
    }
    {
        aw::ErtmSession session(local, remote, false);
        send_count(session, 8);
        (void)session.build_receiver_ready_poll();
        const auto rejected = session.accept(supervisory(1, 2));
        check(rejected.outbound_frames.size() == 6, "REJ retransmits suffix while polling");
        const auto final = session.accept(supervisory(0, 2, false, true));
        check(final.outbound_frames.empty() && session.outstanding_count() == 6, "final does not duplicate REJ resend");
    }
    {
        aw::ErtmSession session(local, remote, false);
        send_count(session, 1);
        (void)session.accept(supervisory(2, 0));
        check(session.transmit_blocked() && session.copy_unacknowledged(32).empty(), "RNR blocks sending");
        (void)session.build_receiver_ready_poll();
        const auto ready = session.accept(supervisory(0, 0, false, true));
        check(!session.transmit_blocked() && ready.outbound_frames.size() == 1, "RR final unblocks and replays");
    }
    {
        aw::ErtmSession session(local, remote, false);
        send_count(session, 32);
        rejects([&] { (void)session.send_information(Bytes{33}); }, "window bounded");
        for (int cycle = 0; cycle < 3; ++cycle) {
            (void)session.accept(supervisory(0, static_cast<std::uint8_t>(((cycle + 1) * 32) & 63)));
            check(session.outstanding_count() == 0, "ACK sequence wraps");
            send_count(session, 32);
        }
    }
    {
        aw::ErtmSession session(local, remote, false);
        send_count(session, 5);
        const auto iframe = aw::encode_l2cap_ertm_information_frame(local, 0, 3, Bytes{7}, false);
        (void)session.accept(iframe);
        (void)session.accept(supervisory(0, 1));
        check(session.outstanding_count() == 2, "stale RR does not retire newer frames");
        check(session.acknowledgement_progress_count() == 3, "ACK progress counts retired ERTM frames");
        const auto srej = session.accept(supervisory(3, 1));
        check(session.outstanding_count() == 2 && srej.outbound_frames.size() == 1, "SREJ can retrieve recently retired frame");
    }
    {
        // The outstanding count may stay constant when a peer ACK frees a
        // slot and the pump immediately fills it with another I-frame. The
        // activation-stage liveness guard must observe ACK progress itself,
        // not mistake that healthy sliding window for a stall.
        aw::ErtmSession session(local, remote, false);
        send_count(session, 2);
        check(session.outstanding_count() == 2 && session.acknowledgement_progress_count() == 0,
              "the initial window has no ACK progress");
        (void)session.accept(supervisory(0, 1));
        (void)session.send_information(Bytes{0xaa});
        check(session.outstanding_count() == 2 && session.acknowledgement_progress_count() == 1,
              "ACK progress is visible even when the outstanding count stays constant");
        (void)session.accept(supervisory(0, 2));
        check(session.outstanding_count() == 1 && session.acknowledgement_progress_count() == 2,
              "later cumulative ACK progress keeps advancing");
    }
    {
        aw::ErtmSession session(local, remote, false);
        send_count(session, 5);
        (void)session.accept(supervisory(0, 5));
        const auto replay = session.accept(supervisory(0, 3));
        check(replay.outbound_frames.size() == 2, "RR behind replays bounded retained history");
        check(aw::decode_l2cap_ertm_frame(remote, replay.outbound_frames[0], false).tx_sequence == 3,
              "history replay begins at requested sequence");
    }
    {
        // Regression: unpolled RR behind oldest only replays min(8, missing) history
        // frames strictly prior to oldest, never re-sending frames in unacknowledged_.
        aw::ErtmSession session(local, remote, false);
        send_count(session, 5);  // tx 0..4
        (void)session.accept(supervisory(0, 3));  // 0,1,2 in history; 3,4 in unacknowledged_ (oldest=3)
        const auto replay = session.accept(supervisory(0, 1));  // missing = 2 (seqs 1, 2)
        check(replay.outbound_frames.size() == 2,
              "unpolled RR behind oldest replays only missing history frames, not unacknowledged_");
        if (replay.outbound_frames.size() == 2) {
            check(aw::decode_l2cap_ertm_frame(remote, replay.outbound_frames[0], false).tx_sequence == 1 &&
                      aw::decode_l2cap_ertm_frame(remote, replay.outbound_frames[1], false).tx_sequence == 2,
                  "replayed history frames are strictly prior to oldest");
        }

        aw::ErtmSession burst(local, remote, false);
        send_count(burst, 14);  // tx 0..13
        (void)burst.accept(supervisory(0, 10));  // 0..9 in history; 10..13 in unacknowledged_ (oldest=10)
        const auto capped = burst.accept(supervisory(0, 0));  // missing = 10 -> min(8, 10) = 8
        check(capped.outbound_frames.size() == 8,
              "history replay is capped at 8 frames strictly prior to oldest");
        if (capped.outbound_frames.size() == 8) {
            check(aw::decode_l2cap_ertm_frame(remote, capped.outbound_frames.front(), false).tx_sequence == 0 &&
                      aw::decode_l2cap_ertm_frame(remote, capped.outbound_frames.back(), false).tx_sequence == 7,
                  "capped replay covers sequences 0..7");
        }
    }
    {
        // A start segment is now accepted and held for reassembly; the
        // malformed-control cases live in the SAR block below.
        aw::ErtmSession session(local, remote, false);
        const auto start = session.accept(Bytes{0, 0x40, 0x01});
        check(start.delivered_sdu.empty(), "a start segment is held, not delivered");
        check(!session.poisoned(), "a start segment does not poison the session");
    }
    {
        // Timeout retransmission pacing: the first four sends are immediate,
        // the next eight wait 5 s, later ones 30 s. The retained slot is
        // never consumed.
        aw::ErtmSession session(0x0042, 0x0043, true);
        (void)session.send_information(Bytes{1, 2, 3});
        check(session.timeout_retransmit(500).size() == 1, "the first timeout copy is immediate");
        check(session.timeout_retransmit(1500).size() == 1, "the second timeout copy is immediate");
        check(session.timeout_retransmit(2500).size() == 1, "the third timeout copy is immediate");
        check(session.timeout_retransmit(3500).size() == 1, "the fourth timeout copy is immediate");
        check(session.timeout_retransmit(4500).empty(), "the fifth copy waits for the 5 s pace");
        check(session.timeout_retransmit(8499).empty(), "5 s minus one tick still waits");
        check(session.timeout_retransmit(8500).size() == 1, "the fifth copy goes out after 5 s");
        check(session.timeout_retransmit(10000).empty(), "the sixth copy waits its own 5 s");
        check(session.timeout_retransmit(13500).size() == 1, "the sixth copy goes out after its 5 s");
        check(session.outstanding_count() == 1, "timeout retransmission never consumes the slot");
        check(aw::ertm_retransmit_delay_ms(1) == 0 && aw::ertm_retransmit_delay_ms(4) == 0 &&
                  aw::ertm_retransmit_delay_ms(5) == 5000 && aw::ertm_retransmit_delay_ms(12) == 5000 &&
                  aw::ertm_retransmit_delay_ms(13) == 30000,
              "the retransmit pace matches the live reference");
        rejects([] { (void)aw::ertm_retransmit_delay_ms(0); }, "a zero send count is rejected");

        // The oldest-frame copy exists and respects transmit blocking.
        aw::ErtmSession blocked(0x0044, 0x0045, true);
        (void)blocked.send_information(Bytes{9});
        (void)blocked.accept(aw::encode_l2cap_ertm_supervisory(0x0044, 2, 1, false, false, true));
        check(blocked.copy_oldest_unacknowledged().empty(), "a blocked peer yields no timeout copy");
        check(blocked.timeout_retransmit(99999).empty(), "a blocked peer never timeout-retransmits");
        check(blocked.transmit_blocked(), "the receiver-not-ready frame blocks transmission");
    }
    {
        // Live 2026-11-16: the Watch sent RNR and then went silent on that CID.
        // Without an RNR timeout the latch blocked the link permanently while
        // the Cloud SETUP replies queued to the cap.
        aw::ErtmSession session(0x0044, 0x0045, true);
        (void)session.send_information(Bytes{7});
        (void)session.accept(aw::encode_l2cap_ertm_supervisory(0x0044, 2, 0, false, false, true));
        check(session.transmit_blocked(), "the peer is marked busy");
        check(!session.expire_peer_busy(1000), "the busy window is stamped on the first tick");
        check(!session.expire_peer_busy(2999), "busy is honoured until the timeout");
        check(session.transmit_blocked(), "busy still blocks just before the timeout");
        check(session.expire_peer_busy(3000), "the latch expires after the 2 s RNR timeout");
        check(!session.transmit_blocked(), "an expired busy latch no longer blocks");
        check(session.timeout_retransmit(3000).size() == 1, "retransmission resumes after expiry");
        check(!session.expire_peer_busy(9000), "an already expired latch reports nothing");
    }
    {
        // The Watch segments large registry and activation payloads; the
        // session must reassemble them and still acknowledge every segment.
        aw::ErtmSession session(0x0046, 0x0047, true);
        const auto start = session.accept(aw::encode_l2cap_ertm_segment(0x0046, 0, 0, 1, Bytes{1, 2, 3}, true));
        check(start.delivered_sdu.empty(), "a start segment delivers nothing yet");
        check(start.acknowledgement_recommended, "a start segment is acknowledged");
        const auto middle = session.accept(aw::encode_l2cap_ertm_segment(0x0046, 1, 0, 2, Bytes{4, 5}, true));
        check(middle.delivered_sdu.empty(), "a continue segment delivers nothing yet");
        const auto end = session.accept(aw::encode_l2cap_ertm_segment(0x0046, 2, 0, 3, Bytes{6}, true));
        check(end.delivered_sdu.size() == 1, "the end segment delivers the SDU");
        check(end.delivered_sdu.front() == (Bytes{1, 2, 3, 4, 5, 6}), "the SDU is reassembled in order");
        const auto plain = session.accept(aw::encode_l2cap_ertm_information_frame(0x0046, 3, 0, Bytes{9}, true));
        check(plain.delivered_sdu.size() == 1 && plain.delivered_sdu.front() == (Bytes{9}),
              "an unsegmented SDU still delivers directly");

        aw::ErtmSession orphan(0x0048, 0x0049, true);
        rejects([&] { (void)orphan.accept(aw::encode_l2cap_ertm_segment(0x0048, 0, 0, 2, Bytes{1}, true)); },
                "a continue without a start is rejected");
        check(orphan.poisoned(), "an orphan segment poisons the session");

        aw::ErtmSession nested(0x004a, 0x004b, true);
        (void)nested.accept(aw::encode_l2cap_ertm_segment(0x004a, 0, 0, 1, Bytes{1}, true));
        rejects([&] { (void)nested.accept(aw::encode_l2cap_ertm_segment(0x004a, 1, 0, 1, Bytes{2}, true)); },
                "a second start inside one SDU is rejected");
        check(nested.poisoned(), "a nested start poisons the session");
    }
    {
        // Live 2026-11-15: the Watch acknowledged the nano snapshot slowly and
        // the Cloud SETUP replies hit a full window; throwing ended the run.
        aw::ErtmSession session(local, remote, true);
        send_count(session, 32);
        check(!session.can_send_now() && session.outstanding_count() == 32,
              "a full transmit window refuses an immediate send");
        check(session.enqueue_pending(Bytes{0xaa, 0xbb}), "an SDU for a full window is queued");
        check(session.pending_count() == 1, "the queued SDU is retained");
        check(session.pump_pending(0).empty(), "nothing is released while the window is full");
        // An RR for the oldest sequence frees exactly one slot.
        (void)session.accept(aw::encode_l2cap_ertm_supervisory(local, 0, 1, false, false, true));
        const auto released = session.pump_pending(0);
        check(released.size() == 1 && session.pending_count() == 0,
              "the queued SDU leaves as soon as an acknowledgement frees a slot");
        const auto decoded = aw::decode_l2cap_ertm_frame(remote, released.front(), true);
        check(decoded.information == Bytes({0xaa, 0xbb}), "the released frame carries the queued SDU");
    }
    {
        // Live 2026-11-16: the Watch acknowledged only when it had data of its
        // own, so the window crept 4 -> 8 while 512 SDUs queued and the run
        // died with "ERTM send queue is full". A poll forces the ACK out.
        aw::ErtmSession session(local, remote, true);
        send_count(session, 4);
        check(!session.poll_if_stalled().has_value(), "a fresh window is not polled");
        std::this_thread::sleep_for(std::chrono::milliseconds(aw::ErtmSession::kPollAfterMs + 150));
        const auto poll = session.poll_if_stalled();
        check(poll.has_value(), "a stalled window is polled");
        if (poll) {
            const auto decoded = aw::decode_l2cap_ertm_frame(remote, *poll, true);
            check(decoded.supervisory && decoded.poll, "the poll is a supervisory frame with P=1");
        }
        check(session.transmit_blocked(), "the window holds while the poll is outstanding");
        check(!session.poll_if_stalled().has_value(), "a second poll waits for the first answer");
        (void)session.accept(aw::encode_l2cap_ertm_supervisory(local, 0, 4, false, true, true));
        check(!session.transmit_blocked(), "the final bit releases the window");
        check(session.outstanding_count() == 0, "the answered poll acknowledges the frames");
    }
    {
        // Inbound supervisory telemetry: each RR/REJ/RNR/SREJ reports its
        // function and sequence so the console can log ACK progress (or the
        // absence of it) without re-decoding payloads.
        aw::ErtmSession session(local, remote, false);
        send_count(session, 4);
        const auto rr = session.accept(supervisory(0, 2));
        check(rr.supervision && rr.supervision_function == 0 && rr.supervision_sequence == 2, "RR telemetry");
        const auto rnr = session.accept(supervisory(2, 2));
        check(rnr.supervision && rnr.supervision_function == 2, "RNR telemetry");
        const auto srej = session.accept(supervisory(3, 0, true));
        check(srej.supervision && srej.supervision_function == 3 && srej.supervision_poll, "SREJ telemetry");
        const auto rej = session.accept(supervisory(1, 2));
        check(rej.supervision && rej.supervision_function == 1, "REJ telemetry");
        const auto plain = session.accept(aw::encode_l2cap_ertm_information_frame(local, 0, 0, Bytes{5}, false));
        check(!plain.supervision && plain.delivered_sdu.size() == 1,
              "an information frame carries no supervision note");
    }
    {
        // The pump holds retransmits/polls back while the peer is silent
        // (live 2026-11-17: the Watch stalls mid-exchange for ~40 s and
        // resumes when left alone); the gate only arms with frames outstanding.
        check(!aw::ertm_peer_is_silent(10000, 0, 3), "a peer that never spoke is not treated as silent");
        check(!aw::ertm_peer_is_silent(20000, 9000, 0), "silence without outstanding frames does not hold the pump");
        check(!aw::ertm_peer_is_silent(13999, 9000, 3), "just under 5 s of silence still pumps");
        check(aw::ertm_peer_is_silent(14000, 9000, 3), "5 s of silence with frames outstanding holds the pump");
        check(aw::ertm_peer_is_silent(30000, 9000, 1), "a long stall keeps holding while frames are outstanding");
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
