#include "aw/network_relay.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;

void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

template <typename Fn>
void rejects(Fn&& fn, std::string_view name) {
    try {
        fn();
        check(false, name);
    } catch (const std::exception&) {
        check(true, name);
    }
}
}  // namespace

int main() {
    const Bytes ike = aw::encode_network_relay_frame(aw::kNetworkRelayIkev2PointToPoint, {});
    check(ike == Bytes({0x04, 0x00, 0x00, 0xfb, 0xff}), "empty IKEv2 frame matches the Internet checksum");
    const Bytes pad = aw::encode_network_relay_frame(aw::kNetworkRelayPadN, Bytes({0x00, 0x00}));
    check(pad == Bytes({0x01, 0x00, 0x02, 0x00, 0x00, 0xfc, 0xff}), "PadN frame matches the Internet checksum");
    const Bytes tcp = aw::encode_network_relay_frame(aw::kNetworkRelayKnownIpv6Tcp, Bytes({0x11}));
    check(tcp == Bytes({0x66, 0x00, 0x01, 0x11, 0x06, 0x61}), "known TCP header check matches the Apple formula");

    aw::NetworkRelayDecoder split;
    check(split.push(Bytes(ike.begin(), ike.begin() + 2)).empty() && split.buffered() == 2,
          "a short chunk stays buffered");
    const auto finished = split.push(Bytes(ike.begin() + 2, ike.end()));
    check(finished.size() == 1 && finished[0].type == aw::kNetworkRelayIkev2PointToPoint && finished[0].payload.empty(),
          "the following chunk completes the IKEv2 frame");

    aw::NetworkRelayDecoder batch;
    Bytes both{0x00, 0x00};
    both.insert(both.end(), pad.begin(), pad.end());
    const auto frames = batch.push(both);
    check(frames.size() == 3 && frames[0].type == aw::kNetworkRelayPad0 && frames[1].type == aw::kNetworkRelayPad0 &&
              frames[2].payload == Bytes({0x00, 0x00}),
          "Pad0 bytes and a PadN frame decode from one chunk");

    rejects([] { (void)aw::encode_network_relay_frame(9, {}); }, "an unknown type is rejected");
    rejects(
        [] {
            aw::NetworkRelayDecoder decoder;
            (void)decoder.push(aw::encode_network_relay_frame(aw::kNetworkRelayPadN, Bytes({0x01})));
        },
        "nonzero PadN is rejected");
    rejects(
        [] {
            aw::NetworkRelayDecoder decoder;
            (void)decoder.push(Bytes({0x04, 0x00, 0x00, 0x00, 0x00}));
        },
        "a bad Internet checksum poisons the decoder");
    rejects(
        [] {
            aw::NetworkRelayDecoder decoder;
            try {
                (void)decoder.push(Bytes({0x04, 0x00, 0x00, 0x00, 0x00}));
            } catch (const std::invalid_argument&) {
            }
            (void)decoder.push(Bytes{});
        },
        "a poisoned decoder stays poisoned");

    rejects(
        [] {
            aw::NetworkRelayDecoder decoder;
            Bytes chunk(65539, 0);
            chunk[0] = aw::kNetworkRelayIkev2PointToPoint;
            chunk[1] = 0xff;
            chunk[2] = 0xff;
            (void)decoder.push(chunk);
            (void)decoder.push(Bytes(65502, 0));
        },
        "the stream buffer limit is enforced");

    std::array<std::uint8_t, 16> source{};
    std::array<std::uint8_t, 16> destination{};
    for (std::size_t i = 0; i < 16; ++i) {
        source[i] = static_cast<std::uint8_t>(0xa0 + i);
        destination[i] = static_cast<std::uint8_t>(0xb0 + i);
    }
    aw::NetworkRelayDecoder addressed(source, destination);
    const auto tcp_frames = addressed.push(tcp);
    check(tcp_frames.size() == 1 && tcp_frames[0].ip_packet.size() == 41 && tcp_frames[0].ip_packet[0] == 0x60 &&
              tcp_frames[0].ip_packet[6] == 6 && tcp_frames[0].ip_packet[7] == 64 &&
              tcp_frames[0].ip_packet[40] == 0x11 &&
              std::equal(source.begin(), source.end(), tcp_frames[0].ip_packet.begin() + 8),
          "known TCP rebuilds an IPv6 header from the Class-D pair");

    const Bytes class_c = aw::encode_network_relay_frame(aw::kNetworkRelayKnownIpv6EspClassC, Bytes{0x22});
    aw::NetworkRelayDecoder class_c_decoder(source, destination);
    const auto class_c_frames = class_c_decoder.push(class_c);
    auto expected_source = source;
    expected_source[8] = 0;
    expected_source[9] = 0x0c;
    check(class_c_frames.size() == 1 && class_c_frames[0].ip_packet[6] == 50 &&
              std::equal(expected_source.begin(), expected_source.end(), class_c_frames[0].ip_packet.begin() + 8),
          "Class-C ESP rewrites byte 9 of the Class-D address to 0x0c");

    const Bytes ect0 = aw::encode_network_relay_frame(aw::kNetworkRelayKnownIpv6TcpEct0, Bytes{0x33});
    aw::NetworkRelayDecoder ect0_decoder(source, destination);
    const auto ect0_frames = ect0_decoder.push(ect0);
    check(ect0_frames.size() == 1 && ect0_frames[0].ip_packet[0] == 0x60 && ect0_frames[0].ip_packet[1] == 0x20,
          "ECT0 known TCP sets traffic class 2");

    rejects([&tcp] {
        aw::NetworkRelayDecoder bare;
        (void)bare.push(tcp);
    }, "known IPv6 without a Class-D pair is rejected");

    // Live type-3 shape from run 17: 0x72 dispatch, 0x33 elided pair, inline traffic class and next header.
    const Bytes lowpan_live{0x72, 0x33, 0xc0, 0x32, 0x91, 0x07, 0x02};
    const Bytes lowpan_frame = aw::encode_network_relay_frame(aw::kNetworkRelayEncapsulated6lowpan, lowpan_live);
    aw::NetworkRelayDecoder lowpan_decoder(source, destination);
    const auto lowpan_frames = lowpan_decoder.push(lowpan_frame);
    check(lowpan_frames.size() == 1 && lowpan_frames[0].ip_packet.size() == 43 &&
              lowpan_frames[0].ip_packet[0] == 0x6c && lowpan_frames[0].ip_packet[6] == 0x32 &&
              lowpan_frames[0].ip_packet[7] == 64 && lowpan_frames[0].ip_packet[40] == 0x91 &&
              std::equal(source.begin(), source.end(), lowpan_frames[0].ip_packet.begin() + 8) &&
              std::equal(destination.begin(), destination.end(), lowpan_frames[0].ip_packet.begin() + 24),
          "type-3 0x72/0x33 rebuilds the live IPHC shape against the Class-D pair");
    const auto lowpan_direct = aw::reconstruct_lowpan_ipv6(lowpan_live, source, destination);
    check(lowpan_direct == lowpan_frames[0].ip_packet, "the public lowpan rebuild matches the decoder frame");

    Bytes lowpan_inline{0x72, 0x30, 0x00, 0x32};
    for (std::size_t i = 0; i < 16; ++i) lowpan_inline.push_back(static_cast<std::uint8_t>(0xc0 + i));
    lowpan_inline.push_back(0xaa);
    aw::NetworkRelayDecoder inline_decoder(source, destination);
    const auto inline_frames =
        inline_decoder.push(aw::encode_network_relay_frame(aw::kNetworkRelayEncapsulated6lowpan, lowpan_inline));
    check(inline_frames.size() == 1 &&
              std::equal(lowpan_inline.begin() + 4, lowpan_inline.begin() + 20, inline_frames[0].ip_packet.begin() + 8) &&
              std::equal(destination.begin(), destination.end(), inline_frames[0].ip_packet.begin() + 24) &&
              inline_frames[0].ip_packet[40] == 0xaa,
          "type-3 0x30 keeps the inline source and the Class-D destination");

    Bytes lowpan_template{0x72, 0x66, 0x00, 0x32, 0x11, 0x12, 0x21, 0x22, 0xbb};
    aw::NetworkRelayDecoder template_decoder(source, destination);
    const auto template_frames =
        template_decoder.push(aw::encode_network_relay_frame(aw::kNetworkRelayEncapsulated6lowpan, lowpan_template));
    auto expected_template_source = source;
    expected_template_source[8] = 0x11;
    expected_template_source[9] = 0x12;
    auto expected_template_destination = destination;
    expected_template_destination[8] = 0x21;
    expected_template_destination[9] = 0x22;
    check(template_frames.size() == 1 &&
              std::equal(expected_template_source.begin(), expected_template_source.end(),
                         template_frames[0].ip_packet.begin() + 8) &&
              std::equal(expected_template_destination.begin(), expected_template_destination.end(),
                         template_frames[0].ip_packet.begin() + 24) &&
              template_frames[0].ip_packet[40] == 0xbb,
          "type-3 0x66 overrides bytes 8-9 of the Class-D pair");

    const Bytes lowpan_multicast{0x79, 0x1b, 0x3a, 1, 2, 3, 4, 5, 6, 7, 8, 0x99, 0xaa};
    aw::NetworkRelayDecoder multicast_decoder(source, destination);
    const auto multicast_frames =
        multicast_decoder.push(aw::encode_network_relay_frame(aw::kNetworkRelayEncapsulated6lowpan, lowpan_multicast));
    check(multicast_frames.size() == 1 && multicast_frames[0].ip_packet[6] == 0x3a &&
              multicast_frames[0].ip_packet[7] == 1 && multicast_frames[0].ip_packet[8] == 0xfe &&
              multicast_frames[0].ip_packet[9] == 0x80 && multicast_frames[0].ip_packet[23] == 8 &&
              multicast_frames[0].ip_packet[24] == 0xff && multicast_frames[0].ip_packet[25] == 0x02 &&
              multicast_frames[0].ip_packet[39] == 0x99 && multicast_frames[0].ip_packet[40] == 0xaa,
          "type-3 link-local multicast uses hop limit one and the one-byte group");

    Bytes clear_ipv6(42, 0);
    clear_ipv6[0] = 0x60;
    clear_ipv6[4] = 0x00;
    clear_ipv6[5] = 0x02;
    clear_ipv6[6] = 50;
    clear_ipv6[7] = 64;
    std::copy(source.begin(), source.end(), clear_ipv6.begin() + 8);
    std::copy(destination.begin(), destination.end(), clear_ipv6.begin() + 24);
    clear_ipv6[40] = 0x91;
    clear_ipv6[41] = 0x07;
    const Bytes best_esp = aw::encode_best_ipv6(clear_ipv6, source, destination);
    check(best_esp.size() == 7 && best_esp[0] == aw::kNetworkRelayKnownIpv6Esp,
          "encode_best_ipv6 picks the known ESP type for the Class-D pair");
    aw::NetworkRelayDecoder best_decoder(source, destination);
    const auto best_frames = best_decoder.push(best_esp);
    check(best_frames.size() == 1 && best_frames[0].ip_packet == clear_ipv6,
          "the known ESP template round-trips the clear packet");

    auto class_c_packet = clear_ipv6;
    class_c_packet[16] = 0;
    class_c_packet[17] = 0x0c;
    class_c_packet[32] = 0;
    class_c_packet[33] = 0x0c;
    const Bytes best_class_c = aw::encode_best_ipv6(class_c_packet, source, destination);
    check(best_class_c[0] == aw::kNetworkRelayKnownIpv6EspClassC,
          "encode_best_ipv6 picks the Class-C ESP type for the Class-C pair");
    auto tcp_packet = clear_ipv6;
    tcp_packet[6] = 6;
    const Bytes best_tcp = aw::encode_best_ipv6(tcp_packet, source, destination);
    check(best_tcp[0] == aw::kNetworkRelayKnownIpv6Tcp, "encode_best_ipv6 picks the known TCP type");
    auto marked_packet = clear_ipv6;
    marked_packet[1] = 0xc0;
    const Bytes best_marked = aw::encode_best_ipv6(marked_packet, source, destination);
    check(best_marked[0] == aw::kNetworkRelayUncompressedIp,
          "encode_best_ipv6 falls back to uncompressed IP for other traffic classes");

    if (failures == 0) std::cout << "network relay ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
