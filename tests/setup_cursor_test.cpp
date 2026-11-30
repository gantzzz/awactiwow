#include "aw/setup_cursor.hpp"

#include <iostream>
#include <string_view>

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

aw::SetupCursor ready() {
    aw::SetupCursor cursor;
    cursor.state = aw::SetupState::ready_to_commit_is_paired;
    cursor.addresses_confirmed = true;
    cursor.ids_auth_consumed = true;
    return cursor;
}
}  // namespace

int main() {
    check(static_cast<int>(aw::setup_state_from_wire(13)) == 13, "activation wire value");
    check(rejected([] { return aw::setup_state_from_wire(0); }), "unknown state is rejected");

    const auto prepared = aw::prepare_is_paired_commit(ready(), true);
    check(prepared.state == aw::SetupState::ready_to_commit_is_paired && prepared.is_paired_intent, "intent is stored");
    check(prepared.transitions == 1, "intent bumps the counter");
    check(rejected([&] { return aw::prepare_is_paired_commit(prepared, true); }), "intent cannot be stored twice");

    const auto cleared = aw::clear_is_paired_intent(prepared, true);
    check(!cleared.is_paired_intent && cleared.state == prepared.state, "retry clears only the intent");

    const auto committed = aw::confirm_is_paired_commit(prepared, true);
    check(committed.state == aw::SetupState::is_paired_committed && !committed.is_paired_intent, "explicit commit");
    check(rejected([&] { return aw::confirm_is_paired_commit(ready(), true); }), "commit without intent is rejected");

    const auto activated = aw::advance_observed_setup(committed, aw::SetupState::activation_confirmed);
    check(activated.state == aw::SetupState::activation_confirmed && activated.observed_setup, "activation evidence");
    const auto setup = aw::advance_observed_setup(activated, aw::SetupState::is_setup_confirmed);
    check(setup.observed_setup && setup.state == aw::SetupState::is_setup_confirmed, "later setup keeps evidence");

    auto missing_auth = committed;
    missing_auth.ids_auth_consumed = false;
    check(rejected([&] { return aw::advance_setup(missing_auth, aw::SetupState::activation_confirmed); }),
          "activation before registration is rejected");
    check(rejected([&] { return aw::advance_setup(committed, aw::SetupState::is_paired_committed); }),
          "isPaired is not a generic step");

    const auto redriven = aw::redrive_activation(activated);
    check(redriven.state == aw::SetupState::is_paired_committed && !redriven.observed_setup && !redriven.is_paired_intent,
          "redrive keeps the pair and drops activation");

    // Early chain, responder ladder (reference: roundTripsAndEnforcesTransientSecretBarriers).
    const aw::SetupCursor initial{};
    check(initial.state == aw::SetupState::pairing_material_persisted, "ladder starts at pairing material");
    const auto bonded = aw::record_smp_bond(initial);
    check(bonded.state == aw::SetupState::smp_bonded_raw && bonded.transitions == initial.transitions + 1,
          "SMP bond commits the raw checkpoint");
    check(rejected([&] { return aw::record_smp_bond(bonded); }), "a second bond is rejected");
    check(rejected([&] { return aw::negotiate_network_relay_prelude(initial, aw::RelayRole::responder); }),
          "prelude without a bond is rejected");
    check(rejected([&] { return aw::negotiate_network_relay_prelude(bonded, aw::RelayRole::none); }),
          "prelude without a role is rejected");

    const auto responder_prelude = aw::negotiate_network_relay_prelude(bonded, aw::RelayRole::responder);
    check(responder_prelude.state == aw::SetupState::network_relay_prelude &&
              responder_prelude.relay_role == aw::RelayRole::responder && responder_prelude.addresses_confirmed,
          "responder prelude confirms the addresses immediately");
    check(rejected([&] { return aw::establish_class_d(responder_prelude, true); }),
          "a responder must not accept a peer quartet");
    const auto responder_class_d = aw::establish_class_d(responder_prelude, false);
    check(responder_class_d.state == aw::SetupState::class_d_established && responder_class_d.addresses_confirmed,
          "responder class D commits the provisional quartet");
    const auto idempotent_class_d = aw::establish_class_d(responder_class_d, false);
    check(idempotent_class_d.state == responder_class_d.state &&
              idempotent_class_d.transitions == responder_class_d.transitions,
          "an established class D is a no-op");

    // Initiator ladder: the quartet stays provisional until the responder
    // notifies (reference: separatesPreludeRoleFromAddressAuthority).
    const auto initiator_prelude = aw::negotiate_network_relay_prelude(bonded, aw::RelayRole::initiator);
    check(initiator_prelude.state == aw::SetupState::network_relay_prelude &&
              initiator_prelude.relay_role == aw::RelayRole::initiator && !initiator_prelude.addresses_confirmed,
          "initiator prelude keeps the quartet provisional");
    check(rejected([&] { return aw::establish_class_d(initiator_prelude, false); }),
          "an unconfirmed initiator requires the responder quartet");
    const auto initiator_class_d = aw::establish_class_d(initiator_prelude, true);
    check(initiator_class_d.state == aw::SetupState::class_d_established && initiator_class_d.addresses_confirmed,
          "initiator class D stores the authoritative quartet");

    const auto renegotiated = aw::negotiate_network_relay_prelude(responder_class_d, aw::RelayRole::initiator);
    check(renegotiated.state == aw::SetupState::class_d_established &&
              renegotiated.relay_role == aw::RelayRole::responder && renegotiated.addresses_confirmed,
          "a confirmed quartet projects through its committed role");

    check(rejected([&] { return aw::pin_local_role(initiator_prelude, aw::RelayRole::responder); }),
          "role pinning requires a confirmed quartet");
    const auto pinned = aw::pin_local_role(initiator_class_d, aw::RelayRole::responder);
    check(pinned.relay_role == aw::RelayRole::responder && pinned.state == aw::SetupState::class_d_established &&
              pinned.transitions == initiator_class_d.transitions + 1,
          "role pinning keeps the state and bumps the counter");
    const auto same_pin = aw::pin_local_role(initiator_class_d, aw::RelayRole::initiator);
    check(same_pin.transitions == initiator_class_d.transitions, "pinning the current role is a no-op");

    const auto class_c = aw::advance_setup(responder_class_d, aw::SetupState::class_c_established);
    check(rejected([&] { return aw::mark_ids_authentication_accepted(responder_class_d); }),
          "IDS auth commits only at class C");
    const auto authed = aw::mark_ids_authentication_accepted(class_c);
    check(authed.state == aw::SetupState::class_c_established && authed.ids_auth_consumed &&
              authed.transitions == class_c.transitions + 1,
          "IDS auth commits at the class C barrier");
    check(rejected([&] { return aw::mark_ids_authentication_accepted(authed); }),
          "IDS auth commits only once");

    check(rejected([&] { return aw::attach_peer_sps_metadata(responder_class_d); }),
          "SPS metadata needs authenticated peer registration");
    const auto with_sps = aw::attach_peer_sps_metadata(authed);
    check(with_sps.peer_sps_metadata_attached && with_sps.state == aw::SetupState::class_c_established,
          "SPS metadata attaches without advancing");

    const auto control = aw::advance_setup(with_sps, aw::SetupState::ids_control_ready);
    check(control.state == aw::SetupState::ids_control_ready && control.ids_auth_consumed,
          "IDS control requires the consumed auth");
    const auto deviced = aw::mark_ids_device_info_exchanged(control);
    check(deviced.ids_device_info_exchanged && deviced.state == aw::SetupState::ids_control_ready &&
              deviced.transitions == control.transitions + 1,
          "device-info checkpoint commits at control");
    check(rejected([&] { return aw::mark_ids_device_info_exchanged(deviced); }),
          "device-info commits only once");
    check(rejected([&] { return aw::mark_ids_device_info_exchanged(class_c); }),
          "device-info precedes control is rejected");

    const auto data = aw::advance_setup(deviced, aw::SetupState::ids_data_ready);
    const auto properties = aw::advance_setup(data, aw::SetupState::initial_properties_received);
    const auto full_ready = aw::advance_setup(properties, aw::SetupState::ready_to_commit_is_paired);
    const auto full_intent = aw::prepare_is_paired_commit(full_ready, true);
    const auto full_committed = aw::confirm_is_paired_commit(full_intent, true);
    check(full_committed.state == aw::SetupState::is_paired_committed, "the full ladder reaches the commit");

    // Revalidation and initial-sync redrive (reference: isPairedCommitRequiresDurableWriteAheadIntent).
    const auto without_evidence = aw::advance_setup(full_committed, aw::SetupState::activation_confirmed);
    check(!without_evidence.observed_setup, "advance alone does not claim evidence");
    const auto revalidated = aw::revalidate_legacy_setup(without_evidence);
    check(revalidated.state == aw::SetupState::is_paired_committed && !revalidated.observed_setup &&
              revalidated.transitions == without_evidence.transitions + 1,
          "legacy revalidation rewinds without evidence");
    check(rejected([&] { return aw::revalidate_legacy_setup(activated); }),
          "revalidation with evidence is rejected");
    const auto sync_redriven = aw::redrive_initial_sync(activated);
    check(sync_redriven.state == aw::SetupState::activation_confirmed && sync_redriven.observed_setup &&
              sync_redriven.transitions == activated.transitions + 1,
          "initial-sync redrive keeps activation and evidence");
    check(rejected([&] { return aw::redrive_initial_sync(full_committed); }),
          "initial-sync redrive requires confirmed activation");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "setup cursor ok\n";
    return 0;
}
