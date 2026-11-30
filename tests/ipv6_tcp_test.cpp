#include "aw/ipv6_tcp.hpp"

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
template <typename Fn>
void rejects(Fn&& fn, std::string_view name) {
    try {
        fn();
        check(false, name);
    } catch (const std::invalid_argument&) {
        check(true, name);
    }
}
std::array<std::uint8_t, 16> address(std::uint8_t host) {
    return {0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0c, host, 0x11, 0x12, 0x13, 0x14, 0x15};
}
}  // namespace

int main() {
    const auto local = address(0x10);
    const auto remote = address(0x20);
    const auto options = aw::encode_tcp_mss_option(1024);
    const std::vector<std::uint8_t> payload{'i', 'd', 's'};
    const auto packet = aw::encode_ipv6_tcp(local, remote, 49152, aw::kIdsControlPort, 0x10203040, 0xa0b0c0d0,
                                            aw::kTcpAck | aw::kTcpPsh, 0xffff, 0, options, payload);
    const auto decoded = aw::decode_ipv6_tcp(packet, true);
    check(packet.size() == 40 + 24 + payload.size() && decoded.hop_limit == 64 && decoded.source == local &&
              decoded.destination_port == aw::kIdsControlPort && decoded.sequence == 0x10203040 &&
              (decoded.flags & aw::kTcpSyn) == 0 && decoded.payload == payload,
          "a Class C TCP segment round-trips with a valid checksum");

    auto corrupted = packet;
    corrupted.back() ^= 1;
    rejects([&] { (void)aw::decode_ipv6_tcp(corrupted, true); }, "a changed TCP payload fails the checksum");
    auto truncated = packet;
    truncated.pop_back();
    rejects([&] { (void)aw::decode_ipv6_tcp(truncated); }, "a truncated IPv6 packet is rejected");
    auto extension = packet;
    extension[6] = 0;
    rejects([&] { (void)aw::decode_ipv6_tcp(extension); }, "an unsupported extension is rejected");
    rejects([&] { (void)aw::encode_ipv6_tcp(local, remote, 0, 1, 0, 0, 0, 0, 0, {}, {}); }, "TCP port zero is rejected");

    const std::uint8_t syn_options[] = {0x02, 0x04, 0x3f, 0xc4, 0x01, 0x03, 0x03, 0x05, 0x01, 0x01, 0x08, 0x0a,
                                        0x80, 0x9a, 0x30, 0x05, 0x00, 0x00, 0x00, 0x00, 0x04, 0x02, 0x22, 0x02};
    const auto peer = aw::parse_tcp_peer_options(syn_options);
    check(peer.window_scale == 5 && peer.sack_permitted && peer.timestamp == 0x809a3005, "live SYN options parse");
    const auto reply = aw::encode_tcp_syn_ack_options(1200, peer, 0x11111111);
    check((reply.size() & 3U) == 0 && reply.size() >= 20 && reply[reply.size() - 8] == 0x80 && reply[reply.size() - 4] == 4,
          "SYN-ACK options echo the watch timestamp and stay aligned");

    std::vector<std::uint8_t> live(40 + 259);
    const std::uint8_t source[] = {0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0d, 0x93, 0x15, 0x0d, 0x5b, 0xa7, 0x6e};
    const std::uint8_t destination[] = {0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0d, 0xc9, 0x32, 0x4f, 0x0b, 0x72, 0x64};
    live[0] = 0x60;
    live[4] = 0x01;
    live[5] = 0x03;
    live[6] = 6;
    live[7] = 64;
    std::copy(std::begin(source), std::end(source), live.begin() + 8);
    std::copy(std::begin(destination), std::end(destination), live.begin() + 24);
    aw::write_tcp_offload_pseudo_checksum(live);
    check(live[56] == 0x5f && live[57] == 0x37, "the live control segment offload checksum is 0x5f37");

    if (failures == 0) std::cout << "ipv6 tcp ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
