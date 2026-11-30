#include "aw/framing.hpp"
#include "aw/nr_link_session.hpp"

#include <algorithm>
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

bool rejected_logic(auto&& call) {
    try {
        const auto unused = call();
        (void)unused;
        return false;
    } catch (const std::logic_error&) {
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

bool all_bytes(const aw::NrLinkUuid& uuid, std::uint8_t value) {
    return std::all_of(uuid.begin(), uuid.end(),
                       [value](std::uint8_t byte) { return byte == value; });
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
        const aw::NrLinkSession session = aw::NrLinkSession::fresh_initiator_preferred();
        const auto parsed = aw::parse_nr_link_prelude(session.outbound_prelude());
        check(parsed.state == aw::NrLinkPairingState::modern_pairing_key_confirmation,
              "fresh initiator advertises state 13");
        check(all_bytes(parsed.uuid, 0x00), "initiator preference zeroes the whole uuid");
        check(parsed.flags == 0, "companion advertises zero flags");
    }

    {
        const aw::NrLinkSession session = aw::NrLinkSession::fresh_responder_preferred();
        const auto parsed = aw::parse_nr_link_prelude(session.outbound_prelude());
        check(all_bytes(parsed.uuid, 0xff), "responder preference fills the whole uuid");
    }

    {
        const aw::NrLinkSession session = aw::NrLinkSession::paired_initiator_preferred();
        const auto parsed = aw::parse_nr_link_prelude(session.outbound_prelude());
        check(parsed.state == aw::NrLinkPairingState::has_completed_pairing,
              "paired preference advertises state 20");
        check(all_bytes(parsed.uuid, 0x00), "paired initiator keeps the zeroed uuid");
    }

    {
        const aw::NrLinkSession session = aw::NrLinkSession::paired_with_preferred_role(
            aw::RelayRole::responder);
        const auto parsed = aw::parse_nr_link_prelude(session.outbound_prelude());
        check(parsed.state == aw::NrLinkPairingState::modern_pairing_key_confirmation,
              "paired with role defaults to state 13");
        check(all_bytes(parsed.uuid, 0xff), "paired responder fills the uuid");
        check(rejected([] {
                  return aw::NrLinkSession::paired_with_preferred_role(aw::RelayRole::none);
              }),
              "role preference must be initiator or responder");
    }

    {
        aw::NrLinkSession session = aw::NrLinkSession::with_local_uuid_for_test(uuid);
        check(rejected_logic([&] { return session.local_role(); }),
              "role is unavailable before negotiation");

        auto remote = uuid;
        remote[0] = 0x80;
        const auto remote_prelude =
            aw::encode_nr_link_prelude_fresh_modern(remote, false, false);
        const auto negotiated = session.accept_remote_prelude(remote_prelude);
        check(negotiated.local_role == aw::RelayRole::initiator,
              "the larger remote uuid takes the responder side");
        check(negotiated.used_state == aw::NrLinkPairingState::modern_pairing_key_confirmation,
              "13/13 reconciles to 13");
        check(negotiated.remote_flags == 0, "remote flags recorded");
        check(negotiated.joint_uuid_hash.size() == 6, "joint hash is six characters");
        check(session.local_role() == aw::RelayRole::initiator, "role stays readable");
        check(rejected_logic([&] { return session.accept_remote_prelude(remote_prelude); }),
              "a second remote prelude is rejected");
        check(rejected_logic([&] { return session.outbound_prelude(); }),
              "the outbound prelude is rejected after negotiation");
    }

    {
        aw::NrLinkSession session = aw::NrLinkSession::with_local_uuid_for_test(uuid);
        auto remote = uuid;
        remote[15] = 0x0e;
        const auto negotiated = session.accept_remote_prelude(
            aw::encode_nr_link_prelude_fresh_modern(remote, true, false));
        check(negotiated.local_role == aw::RelayRole::responder,
              "the larger local uuid takes the responder side");
        check(negotiated.remote_flags == aw::kNrLinkPreludeFlagCompanionApl,
              "companion-apl flag is tolerated and recorded");
    }

    {
        const auto remote = [&] {
            auto value = uuid;
            value[0] = 0x80;
            return value;
        }();

        auto session = aw::NrLinkSession::with_local_uuid_for_test(uuid);
        auto wrong_version = aw::encode_nr_link_prelude_fresh_modern(remote, false, false);
        wrong_version[8] = 2;
        rewrite_checksum(wrong_version);
        check(rejected([&] { return session.accept_remote_prelude(wrong_version); }),
              "unsupported prelude version rejects");

        check(rejected([&] {
                  return session.accept_remote_prelude(aw::encode_nr_link_prelude(
                      aw::NrLinkPairingState::pair_with_ids_keys, remote, 0));
              }),
              "an ids-keys remote state rejects");

        check(rejected([&] {
                  return session.accept_remote_prelude(aw::encode_nr_link_prelude(
                      aw::NrLinkPairingState::has_completed_pairing, remote, 0));
              }),
              "13/20 is not bilateral");

        check(rejected([&] {
                  return session.accept_remote_prelude(aw::encode_nr_link_prelude_fresh_modern(
                      remote, false, true));
              }),
              "CompanionAPL/TLS rejects");

        check(rejected([&] {
                  return session.accept_remote_prelude(
                      aw::encode_nr_link_prelude(
                          aw::NrLinkPairingState::modern_pairing_key_confirmation, remote,
                          0x0004));
              }),
              "unknown flags reject");
    }

    if (failures == 0) std::cout << "nr link session ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
