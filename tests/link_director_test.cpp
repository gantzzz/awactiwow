#include "aw/ike.hpp"
#include "aw/link_director.hpp"
#include "aw/ordinary_ike.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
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
    const auto hello = aw::encode_link_director_message(0x0123456789abcdefULL, aw::kLinkDirectorHello);
    check(hello.size() == 19, "Hello encodes to 19 bytes");
    check(hello[0] == 2 && hello[1] == 0 && hello[2] == 0 && hello[3] == 3, "Hello declares three TLV bytes");
    check(hello[16] == 1 && hello[17] == 0 && hello[18] == 0, "Hello carries a zero-length Hello TLV");
    const auto hello_text = aw::describe_link_director_message(hello);
    check(hello_text.find("version=2 tlvBytes=3 tlvCount=1") != std::string::npos, "Hello describes as one TLV");
    check(hello_text.find("type=1 Hello length=0 value=-") != std::string::npos, "Hello names the Hello TLV");
    check(hello_text.find("89abcdef") == std::string::npos, "the identifier is never described");

    const auto state = aw::encode_link_director_message(7, aw::kLinkDirectorDeviceLinkState);
    check(state.size() == 20 && state[16] == 6 && state[18] == 1 && state[19] == 1,
          "DeviceLinkState carries the Scalable subtype");
    const auto state_text = aw::describe_link_director_message(state);
    check(state_text.find("type=6 DeviceLinkState length=1 value=01") != std::string::npos,
          "DeviceLinkState describes as one TLV");

    const auto wifi_update = aw::encode_link_director_message_with_value(7, 0x02, std::vector<std::uint8_t>{0x16});
    const auto wifi_text = aw::describe_link_director_message(wifi_update);
    check(wifi_text.find("type=2 UpdateWiFiAddressIPv6 length=1 value=16") != std::string::npos,
          "an experimental Wi-Fi announcement round-trips");
    rejects([&] { (void)aw::encode_link_director_message_with_value(1, 99, std::span<const std::uint8_t>()); },
            "a type outside the recovered map is rejected");

    rejects([] { (void)aw::encode_link_director_message(0, aw::kLinkDirectorHello); }, "a zero identifier is rejected");
    rejects([] { (void)aw::encode_link_director_message(1, 99); }, "an unknown message type is rejected");
    rejects([&] {
        auto broken = hello;
        broken[0] = 3;
        (void)aw::describe_link_director_message(broken);
    }, "a bad version is rejected");
    rejects([&] {
        auto broken = hello;
        broken[3] = 9;
        (void)aw::describe_link_director_message(broken);
    }, "a TLV length mismatch is rejected");
    rejects([&] {
        auto broken = hello;
        broken.resize(18);
        (void)aw::describe_link_director_message(broken);
    }, "a truncated message is rejected");

    check(aw::link_director_sequence_seed() > 0, "the sequence seed is positive");

    aw::OrdinaryResponderProfile profile;
    profile.device_name = "iPhone";
    profile.build_version = "23G71";
    profile.local_prelude = "prelude";
    const std::uint8_t ids[] = {1, 2, 3, 4};
    profile.ids_device_id = ids;
    profile.device_type = 1;
    profile.keys_after_first_unlock = true;
    profile.always_on_wifi = true;
    const auto metadata = aw::encode_ordinary_metadata_plaintext(profile);
    check(metadata.size() == 77 + 7 + 6 + 5 + 8 + 4, "the metadata chain matches the recovered formula");
    const auto payloads = aw::parse_ike_payload_chain(41, metadata);
    check(payloads.size() == 9, "the metadata chain carries nine notifies");
    check(payloads.front().body.size() == 6 && payloads.front().body[2] == 0xbd && payloads.front().body[3] == 0xda &&
              payloads.front().body[4] == 0 && payloads.front().body[5] == 24,
          "the metadata chain starts with the terminus version");
    bool saw_unlock = false;
    bool saw_prelude = false;
    bool saw_ids = false;
    for (const auto& payload : payloads) {
        const std::uint16_t type =
            static_cast<std::uint16_t>((payload.body[2] << 8) | payload.body[3]);
        if (type == 0xbe3d) {
            saw_unlock = payload.body.size() == 5 && payload.body[4] == 0x80;
        }
        if (type == 0xbdd9) {
            saw_prelude = std::string(payload.body.begin() + 4, payload.body.end()) == "prelude";
        }
        if (type == 0xbddf) {
            saw_ids = payload.body.size() - 4 == 4;
        }
    }
    check(saw_unlock, "the metadata chain announces the local unlock");
    check(saw_prelude, "the metadata chain carries the local prelude");
    check(saw_ids, "the metadata chain carries the IDS device id");

    const auto unlock = aw::encode_class_c_unlock_plaintext(true);
    const auto unlock_observation = aw::parse_ordinary_post_connect_plaintext(unlock);
    check(unlock_observation.has_unlock && unlock_observation.unlocked, "the unlock announcement observes as unlocked");
    const auto lock = aw::encode_class_c_unlock_plaintext(false);
    const auto lock_observation = aw::parse_ordinary_post_connect_plaintext(lock);
    check(lock_observation.has_unlock && !lock_observation.unlocked, "the lock announcement observes as locked");

    const auto director = aw::encode_link_director_plaintext(42, aw::kLinkDirectorDeviceLinkState);
    const auto director_observation = aw::parse_ordinary_post_connect_plaintext(director);
    check(director_observation.has_link_director &&
              director_observation.link_director.find("type=6 DeviceLinkState length=1 value=01") !=
                  std::string::npos,
          "the director announcement describes as DeviceLinkState");
    check(director_observation.notify_shape.find("0xC60E") != std::string::npos,
          "the director notify type appears in the observed shape");

    const auto class_c_idr = aw::ordinary_service_identifier(true);
    check(class_c_idr.size() == 47 && class_c_idr[0] == 11,
          "the Class-C service identifier is the 47-byte tagged form");
    check(aw::ordinary_service_identifier(false).size() == 47,
          "the Class-D service identifier is 47 bytes too");
    std::array<std::uint8_t, 76> response_auth{};
    const std::array<std::uint8_t, 4> responder_child{7, 8, 9, 10};
    aw::OrdinaryResponderProfile responder_profile;
    responder_profile.device_name = "iPhone";
    responder_profile.build_version = "23G71";
    responder_profile.local_prelude = "prelude";
    responder_profile.initiator_class_c = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    responder_profile.responder_class_c = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    const auto class_c_response = aw::encode_ordinary_ike_auth_response(class_c_idr, response_auth,
                                                                       responder_child, responder_profile, true);
    check(aw::parse_ordinary_ike_auth_response(class_c_response, class_c_idr, response_auth, responder_profile,
                                               true) == responder_child,
          "the Class-C responder response round-trips with the service identifier");

    if (failures != 0) {
        std::cerr << failures << " checks failed\n";
        return 1;
    }
    std::cout << "ok\n";
    return 0;
}
