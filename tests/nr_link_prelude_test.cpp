#include "aw/framing.hpp"
#include "aw/nr_link_prelude.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

bool rejected(auto&& call) {
    try {
        const auto unused = call();
        (void)unused;
        return false;
    } catch (const std::invalid_argument&) {
        return true;
    }
}

aw::NrLinkUuid synthetic_uuid() {
    aw::NrLinkUuid uuid{};
    for (std::size_t index = 0; index < uuid.size(); ++index) {
        uuid[index] = static_cast<std::uint8_t>(index);
    }
    return uuid;
}

std::vector<std::uint8_t> bytes(std::initializer_list<int> values) {
    std::vector<std::uint8_t> output;
    output.reserve(values.size());
    for (const int value : values) {
        output.push_back(static_cast<std::uint8_t>(value));
    }
    return output;
}

void rewrite_checksum(std::vector<std::uint8_t>& encoded) {
    const auto checksum = aw::internet_checksum(
        std::span<const std::uint8_t>(encoded).first(encoded.size() - 2));
    encoded[encoded.size() - 2] = static_cast<std::uint8_t>(checksum >> 8);
    encoded[encoded.size() - 1] = static_cast<std::uint8_t>(checksum);
}
}  // namespace

int main() {
    const auto uuid = synthetic_uuid();

    {
        const auto encoded = aw::encode_nr_link_prelude_fresh_modern(uuid, false, false);
        const auto expected = bytes({
            0x54, 0x45, 0x52, 0x4d, 0x49, 0x4e, 0x55, 0x53,
            0x01, 0x0d, 0x00, 0x18,
            0x04, 0x00, 0x10,
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x05, 0x00, 0x02, 0x00, 0x00,
            0x65, 0x67});
        check(encoded == expected, "fresh modern known-answer vector");
        const auto parsed = aw::parse_nr_link_prelude(encoded);
        check(parsed.version == 1, "vector version");
        check(parsed.state == aw::NrLinkPairingState::modern_pairing_key_confirmation,
              "vector state");
        check(parsed.flags == 0, "vector flags");
        check(parsed.uuid == uuid, "vector uuid");
        check(!parsed.companion_apl(), "vector companion-apl clear");
        check(!parsed.uses_tls(), "vector tls clear");
    }

    {
        const std::array<std::uint16_t, 4> expected = {0x6567, 0x6566, 0x6565, 0x6564};
        for (std::size_t index = 0; index < expected.size(); ++index) {
            const auto encoded = aw::encode_nr_link_prelude(
                aw::NrLinkPairingState::modern_pairing_key_confirmation, uuid,
                static_cast<std::uint16_t>(index));
            const auto checksum = static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(encoded[encoded.size() - 2]) << 8) |
                encoded[encoded.size() - 1]);
            check(checksum == expected[index], "checksum for the flag combination");
            check(aw::parse_nr_link_prelude(encoded).flags == index, "flags round-trip");
        }
    }

    {
        const auto standard = aw::encode_nr_link_prelude_fresh_modern(uuid, true, true);
        std::vector<std::uint8_t> extended(standard.begin(), standard.begin() + 36);
        extended[10] = 0;
        extended[11] = 28;
        extended.push_back(9);
        extended.push_back(0);
        extended.push_back(1);
        extended.push_back(0x55);
        extended.push_back(0);
        extended.push_back(0);
        rewrite_checksum(extended);
        const auto parsed = aw::parse_nr_link_prelude(extended);
        check(parsed.uuid == uuid, "extended uuid survives");
        check(parsed.companion_apl() && parsed.uses_tls(), "extended flags survive");
    }

    {
        const auto valid = aw::encode_nr_link_prelude_fresh_modern(uuid, false, false);
        auto corrupt_magic = valid;
        corrupt_magic[0] = static_cast<std::uint8_t>(corrupt_magic[0] ^ 1);
        check(rejected([&] { return aw::parse_nr_link_prelude(corrupt_magic); }),
              "corrupt magic rejected");
        auto corrupt_checksum = valid;
        corrupt_checksum[20] = static_cast<std::uint8_t>(corrupt_checksum[20] ^ 1);
        check(rejected([&] { return aw::parse_nr_link_prelude(corrupt_checksum); }),
              "corrupt checksum rejected");
        auto corrupt_length = valid;
        corrupt_length[11] = 23;
        check(rejected([&] { return aw::parse_nr_link_prelude(corrupt_length); }),
              "corrupt length rejected");
        auto unknown_state = valid;
        unknown_state[9] = 99;
        rewrite_checksum(unknown_state);
        check(rejected([&] { return aw::parse_nr_link_prelude(unknown_state); }),
              "unknown state rejected");
    }

    {
        aw::NrLinkUuid smaller{};
        aw::NrLinkUuid larger{};
        smaller[0] = 0x7f;
        larger[0] = 0x80;
        check(aw::elect_nr_link_role(smaller, larger) == aw::RelayRole::initiator,
              "smaller uuid initiates");
        check(aw::elect_nr_link_role(larger, smaller) == aw::RelayRole::responder,
              "larger uuid responds");
        check(rejected([&] { return aw::elect_nr_link_role(smaller, smaller); }),
              "equal uuids rejected");
    }

    {
        using aw::NrLinkPairingState;
        const std::array<NrLinkPairingState, 6> states = {
            NrLinkPairingState::invalid,
            NrLinkPairingState::pair_with_oob_key,
            NrLinkPairingState::pair_with_ids_keys,
            NrLinkPairingState::pair_with_oob_key_or_ids_keys,
            NrLinkPairingState::modern_pairing_key_confirmation,
            NrLinkPairingState::has_completed_pairing};
        const std::array<std::array<int, 6>, 6> expected = {{
            {{0, -1, 0, 0, -1, 0}},
            {{-1, 10, -1, 10, -1, -1}},
            {{-1, -1, 11, 11, -1, 11}},
            {{-1, 10, 11, 12, -1, 12}},
            {{-1, -1, 11, 12, 13, 13}},
            {{-1, -1, 11, 12, -1, 20}},
        }};
        for (std::size_t local = 0; local < states.size(); ++local) {
            for (std::size_t remote = 0; remote < states.size(); ++remote) {
                const int want = expected[local][remote];
                if (want < 0) {
                    check(rejected([&] {
                              return aw::reconcile_nr_link_states(states[local], states[remote]);
                          }),
                          "directional incompatibility");
                } else {
                    check(static_cast<int>(aw::reconcile_nr_link_states(states[local], states[remote])) ==
                              want,
                          "reconciliation result");
                }
            }
        }
        check(!aw::nr_link_states_bilaterally_compatible(
                  NrLinkPairingState::modern_pairing_key_confirmation,
                  NrLinkPairingState::has_completed_pairing),
              "13/20 is not bilateral");
        check(aw::nr_link_states_bilaterally_compatible(
                  NrLinkPairingState::modern_pairing_key_confirmation,
                  NrLinkPairingState::modern_pairing_key_confirmation),
              "13/13 is bilateral");
    }

    {
        const auto first = synthetic_uuid();
        auto second = synthetic_uuid();
        for (std::size_t index = 0; index < second.size(); ++index) {
            second[index] = static_cast<std::uint8_t>(
                second[index] ^ static_cast<std::uint8_t>(0xf0 + index));
        }
        const auto forward = aw::joint_nr_link_uuid_hash(first, second);
        const auto reverse = aw::joint_nr_link_uuid_hash(second, first);
        check(forward.size() == 6, "joint hash is six characters");
        check(forward == reverse, "joint hash is order independent");
        check(first == synthetic_uuid(), "joint hash leaves inputs unchanged");
    }

    if (failures == 0) std::cout << "nr link prelude ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
