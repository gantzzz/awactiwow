#include "aw/ids_control.hpp"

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
}  // namespace

int main() {
    aw::IdsControlHello hello;
    hello.control_channel_version = "5";
    hello.product_name = "P";
    hello.product_version = "V";
    hello.product_build_version = "B";
    hello.model = "M";
    hello.pairing_protocol_version = 0x01020304;
    hello.min_compatibility_version = 0x11121314;
    hello.max_compatibility_version = 0x21222324;
    hello.instance_id = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    hello.device_unique_id = {0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00};
    hello.capability_flags = 0x0102030405060708ULL;
    hello.service_min_compatibility_version = 32;
    const std::uint8_t expected[] = {
        0x00, 0x58, 0x01, 0x00, 0x01, 0x35, 0x00, 0x01, 0x50, 0x00, 0x01, 0x56, 0x00, 0x01, 0x42, 0x00, 0x01, 0x4d,
        0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x04, 0x11, 0x12, 0x13, 0x14, 0x01, 0x00, 0x04, 0x21, 0x22, 0x23, 0x24,
        0x02, 0x00, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x05, 0x00, 0x10, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, 0x00, 0x03, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x04, 0x00, 0x02, 0x00, 0x20};
    const auto encoded = aw::encode_ids_control_hello(hello);
    check(encoded.size() == sizeof(expected) && std::equal(std::begin(expected), std::end(expected), encoded.begin()),
          "Hello matches the current wire vector");
    const auto decoded = aw::decode_ids_control_hello(encoded);
    check(decoded.product_name == "P" && decoded.pairing_protocol_version == 0x01020304 &&
              decoded.capability_flags == hello.capability_flags && decoded.instance_id == hello.instance_id &&
              decoded.service_min_compatibility_version == 32,
          "Hello round-trips the fixed fields");
    auto broken = encoded;
    broken[1] = 0;
    rejects([&] { (void)aw::decode_ids_control_hello(broken); }, "an outer length mismatch is rejected");
    hello.product_name.clear();
    rejects([&] { (void)aw::encode_ids_control_hello(hello); }, "an empty required Hello string is rejected");

    const std::string remote_guid = "00112233-4455-6677-8899-aabbccddeeff";
    const std::string local_guid = "ffeeddcc-bbaa-9988-7766-554433221100";
    aw::IdsControlSetup setup;
    setup.local_port = 0x1234;
    setup.remote_port = aw::kIdsDataPort;
    setup.remote_guid = remote_guid;
    setup.account = "a";
    setup.service = "s";
    setup.name = "n";
    const auto setup_frame = aw::encode_ids_control_setup(setup);
    const std::uint8_t setup_prefix[] = {0x00, 0x37, 0x02, 0x06, 0x12, 0x34, 0xef, 0x82, 0x00, 0x24, 0x00, 0x00,
                                        0x00, 0x01, 0x00, 0x01, 0x00, 0x01};
    check(setup_frame.size() == 2 + 55 &&
              std::equal(std::begin(setup_prefix), std::end(setup_prefix), setup_frame.begin()) &&
              std::equal(remote_guid.begin(), remote_guid.end(), setup_frame.begin() + sizeof(setup_prefix)) &&
              setup_frame[setup_frame.size() - 3] == 'a' && setup_frame.back() == 'n',
          "SetupChannel matches the 16-byte header vector");
    const auto setup_decoded = aw::decode_ids_control_setup(setup_frame);
    check(setup_decoded.protocol == aw::kIdsProtocolTcp && setup_decoded.remote_port == aw::kIdsDataPort &&
              setup_decoded.for_local_guid.empty() && setup_decoded.account == "a" && setup_decoded.direct_flags.empty(),
          "SetupChannel round-trips an absent local GUID");
    setup.direct_flags = {1, 2, 3, 4, 5, 6, 7, 8};
    rejects([&] { (void)aw::encode_ids_control_setup(setup); }, "ordinary setup rejects direct flags");
    setup.type = aw::kIdsControlDirectSetup;
    setup.protocol = aw::kIdsProtocolUdp;
    const auto direct = aw::encode_ids_control_setup(setup);
    const auto direct_decoded = aw::decode_ids_control_setup(direct);
    check(direct.size() == 2 + 0x3f && direct[2] == aw::kIdsControlDirectSetup && direct_decoded.direct_flags == setup.direct_flags,
          "direct setup carries exactly eight flag bytes");

    aw::IdsControlEncryptedSetup encrypted;
    encrypted.local_port = 0x2345;
    encrypted.remote_port = aw::kIdsDataPort;
    encrypted.remote_guid = remote_guid;
    encrypted.for_local_guid = local_guid;
    encrypted.account = "a";
    encrypted.service = "s";
    encrypted.name = "n";
    encrypted.ssrc = 0x11223344;
    encrypted.start_sequence = 0x5566;
    for (std::size_t index = 0; index < encrypted.key_material.size(); ++index) {
        encrypted.key_material[index] = static_cast<std::uint8_t>(index);
    }
    const auto encrypted_frame = aw::encode_ids_control_encrypted_setup(encrypted);
    const std::uint8_t encrypted_prefix[] = {0x00, 0x9f, 0x06, 0x11, 0x23, 0x45, 0xef, 0x82, 0x00, 0x24, 0x00, 0x24,
                                             0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                             0x00, 0x3c};
    const auto encrypted_decoded = aw::decode_ids_control_encrypted_setup(encrypted_frame);
    check(encrypted_frame.size() >= sizeof(encrypted_prefix) &&
              std::equal(std::begin(encrypted_prefix), std::end(encrypted_prefix), encrypted_frame.begin()) &&
              encrypted_decoded.ssrc == 0x11223344 && encrypted_decoded.key_material == encrypted.key_material &&
              encrypted_decoded.for_local_guid == local_guid,
          "encrypted setup matches the 24-byte header vector");
    std::array<std::uint8_t, aw::kIdsContributionLength> local{};
    local.fill(0xaa);
    const auto mixed = aw::mix_ids_contributions(local, encrypted.key_material);
    bool mix_ok = true;
    for (std::size_t index = 0; index < mixed.size(); ++index) mix_ok = mix_ok && mixed[index] == static_cast<std::uint8_t>(0xaa ^ index);
    check(mix_ok, "the two 60-byte contributions mix by XOR");

    // Run-19 live captures from the real Watch (113-byte Hello, 103-byte setup).
    const std::vector<std::uint8_t> live_hello = {
        0x00, 0x6f, 0x01, 0x00, 0x01, 0x35, 0x00, 0x08, 0x57, 0x61, 0x74, 0x63, 0x68, 0x20, 0x4f, 0x53,
        0x00, 0x04, 0x32, 0x36, 0x2e, 0x32, 0x00, 0x06, 0x32, 0x33, 0x53, 0x33, 0x30, 0x33, 0x00, 0x09,
        0x57, 0x61, 0x74, 0x63, 0x68, 0x37, 0x2c, 0x31, 0x38, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x19, 0x02, 0x00, 0x10, 0x68, 0x3f,
        0x80, 0xe0, 0x7f, 0x56, 0x4d, 0xfa, 0x89, 0x65, 0x63, 0x81, 0x10, 0x1b, 0x7f, 0x1f, 0x05, 0x00,
        0x10, 0x58, 0xf2, 0xfe, 0x0e, 0x50, 0xa1, 0x4c, 0xc6, 0xbb, 0x1d, 0x25, 0x5e, 0x53, 0x0b, 0xb3,
        0x67, 0x03, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0xff, 0x04, 0x00, 0x02, 0x00,
        0x1f,
    };
    const auto live_hello_decoded = aw::decode_ids_control_hello(live_hello);
    check(live_hello_decoded.control_channel_version == "5" && live_hello_decoded.product_name == "Watch OS" &&
              live_hello_decoded.product_version == "26.2" && live_hello_decoded.product_build_version == "23S303" &&
              live_hello_decoded.model == "Watch7,18" && live_hello_decoded.pairing_protocol_version == 25 &&
              live_hello_decoded.min_compatibility_version == 0 &&
              live_hello_decoded.max_compatibility_version == 25 &&
              live_hello_decoded.service_min_compatibility_version == 31 &&
              live_hello_decoded.capability_flags == 0xbff && live_hello_decoded.instance_id[0] == 0x68 &&
              live_hello_decoded.device_unique_id[0] == 0x58,
          "the run-19 Watch Hello fixture decodes with the reference fields");

    const std::vector<std::uint8_t> live_setup = {
        0x00, 0x65, 0x02, 0x06, 0x04, 0x02, 0xef, 0x82, 0x00, 0x24, 0x00, 0x00, 0x00, 0x07, 0x00, 0x0d,
        0x00, 0x1d, 0x39, 0x44, 0x30, 0x46, 0x30, 0x37, 0x36, 0x35, 0x2d, 0x45, 0x39, 0x34, 0x46, 0x2d,
        0x34, 0x32, 0x30, 0x34, 0x2d, 0x41, 0x34, 0x39, 0x38, 0x2d, 0x36, 0x33, 0x46, 0x34, 0x37, 0x34,
        0x35, 0x35, 0x34, 0x30, 0x46, 0x39, 0x69, 0x64, 0x73, 0x74, 0x65, 0x73, 0x74, 0x6c, 0x6f, 0x63,
        0x61, 0x6c, 0x64, 0x65, 0x6c, 0x69, 0x76, 0x65, 0x72, 0x79, 0x55, 0x54, 0x75, 0x6e, 0x44, 0x65,
        0x6c, 0x69, 0x76, 0x65, 0x72, 0x79, 0x2d, 0x44, 0x65, 0x66, 0x61, 0x75, 0x6c, 0x74, 0x2d, 0x55,
        0x72, 0x67, 0x65, 0x6e, 0x74, 0x2d, 0x43,
    };
    const auto live_setup_decoded = aw::decode_ids_control_setup(live_setup);
    check(live_setup_decoded.type == aw::kIdsControlSetup && live_setup_decoded.protocol == aw::kIdsProtocolTcp &&
              live_setup_decoded.local_port == 1026 && live_setup_decoded.remote_port == aw::kIdsDataPort &&
              live_setup_decoded.remote_guid.size() == 36 &&
              live_setup_decoded.remote_guid.compare(0, 4, "9D0F") == 0 && live_setup_decoded.for_local_guid.empty() &&
              live_setup_decoded.account == "idstest" && live_setup_decoded.service == "localdelivery" &&
              live_setup_decoded.name == "UTunDelivery-Default-Urgent-C",
          "the run-19 Watch setup fixture decodes with the reference fields");

    // DirectMsgInfo: the Watch form (version=1, features=0x6 seen live) and
    // our basic advertisement (IDSDaemon.writeIDSDirectMessageInfo layout).
    const std::vector<std::uint8_t> watch_info = {0x00, 0x11, 0x0e, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06};
    const auto watch_info_decoded = aw::decode_ids_control_direct_msg_info(watch_info);
    check(watch_info_decoded.version == 1 && watch_info_decoded.features == 0x6,
          "the Watch DirectMsgInfo decodes version and features");
    const auto basic_info = aw::encode_ids_control_direct_msg_info(aw::IdsControlDirectMsgInfo{});
    check(basic_info.size() == 19 && basic_info[0] == 0x00 && basic_info[1] == 0x11 && basic_info[2] == 0x0e &&
              basic_info[3] == 0x01 && basic_info[18] == 0x00,
          "the basic DirectMsgInfo encodes the reference layout");

    aw::IdsControlFrameSplitter control_splitter;
    check(control_splitter.push(std::span<const std::uint8_t>(live_hello).subspan(0, 5)).empty() &&
              control_splitter.buffered() == 5,
          "a partial control chunk stays buffered");
    const auto control_frames = control_splitter.push(std::span<const std::uint8_t>(live_hello).subspan(5));
    check(control_frames.size() == 1 && control_frames[0] == live_hello,
          "the control splitter completes the Hello frame");

    if (failures == 0) std::cout << "ids control ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
