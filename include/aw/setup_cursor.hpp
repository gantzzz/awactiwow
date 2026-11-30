#pragma once

#include <cstdint>

namespace aw {

// Durable setup cursor. It records which checkpoint is legal next. It does not
// store keys, open a link, or tell the watch that pairing is finished.
enum class SetupState : int {
    pairing_material_persisted = 1,
    smp_bonded_raw = 2,
    stock_bond_imported = 3,
    stock_encrypted_reconnect = 4,
    network_relay_prelude = 5,
    class_d_established = 6,
    class_c_established = 7,
    ids_control_ready = 8,
    ids_data_ready = 9,
    initial_properties_received = 10,
    ready_to_commit_is_paired = 11,
    is_paired_committed = 12,
    activation_confirmed = 13,
    is_setup_confirmed = 14,
    paired_sync_complete = 15,
    setup_complete = 16,
    clock_visible_confirmed = 17,
    operational_health_confirmed = 18,
};

// Prelude role elected by the NRLinkBluetooth prelude. The Watch is the
// ordinary-IKE initiator in the initial pairing quartet. A companion elected
// responder confirms the addresses immediately; an elected initiator keeps
// them provisional until the Watch responder returns its authenticated
// address notifies.
enum class RelayRole : int {
    none = 0,
    initiator = 1,
    responder = 2,
};

struct SetupCursor {
    SetupState state = SetupState::pairing_material_persisted;
    std::uint64_t transitions = 0;
    bool addresses_confirmed = false;
    bool ids_auth_consumed = false;
    bool is_paired_intent = false;
    bool observed_setup = false;
    RelayRole relay_role = RelayRole::none;
    bool ids_device_info_exchanged = false;
    bool peer_sps_metadata_attached = false;
};

[[nodiscard]] SetupState setup_state_from_wire(int wire);

[[nodiscard]] SetupCursor prepare_is_paired_commit(SetupCursor cursor, bool explicit_confirmation);
[[nodiscard]] SetupCursor clear_is_paired_intent(SetupCursor cursor, bool explicit_retry);
[[nodiscard]] SetupCursor confirm_is_paired_commit(SetupCursor cursor, bool explicit_confirmation);
[[nodiscard]] SetupCursor advance_setup(SetupCursor cursor, SetupState next);
[[nodiscard]] SetupCursor advance_observed_setup(SetupCursor cursor, SetupState next);
[[nodiscard]] SetupCursor redrive_activation(SetupCursor cursor);
[[nodiscard]] SetupCursor record_smp_bond(SetupCursor cursor);
[[nodiscard]] SetupCursor negotiate_network_relay_prelude(SetupCursor cursor, RelayRole role);
[[nodiscard]] SetupCursor pin_local_role(SetupCursor cursor, RelayRole role);
[[nodiscard]] SetupCursor establish_class_d(SetupCursor cursor, bool responder_quartet);
[[nodiscard]] SetupCursor mark_ids_authentication_accepted(SetupCursor cursor);
[[nodiscard]] SetupCursor attach_peer_sps_metadata(SetupCursor cursor);
[[nodiscard]] SetupCursor mark_ids_device_info_exchanged(SetupCursor cursor);
[[nodiscard]] SetupCursor revalidate_legacy_setup(SetupCursor cursor);
[[nodiscard]] SetupCursor redrive_initial_sync(SetupCursor cursor);

}  // namespace aw
