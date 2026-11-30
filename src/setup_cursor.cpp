#include "aw/setup_cursor.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <stdexcept>

namespace aw {
namespace {

constexpr int state_code(SetupState s) noexcept {
    return static_cast<int>(s);
}

bool is_valid_state(SetupState s) noexcept {
    const int code = state_code(s);
    return code >= state_code(SetupState::pairing_material_persisted) &&
           code <= state_code(SetupState::operational_health_confirmed);
}

void bump_and_normalize(SetupCursor& cursor) {
    if (cursor.transitions == std::numeric_limits<std::uint64_t>::max()) {
        throw std::invalid_argument("SetupCursor transition count overflow");
    }
    ++cursor.transitions;
    if (state_code(cursor.state) < state_code(SetupState::activation_confirmed)) {
        cursor.observed_setup = false;
    }
}

bool is_direct_entry_blocked(SetupState next) noexcept {
    return next == SetupState::smp_bonded_raw ||
           next == SetupState::network_relay_prelude ||
           next == SetupState::class_d_established ||
           next == SetupState::is_paired_committed;
}

}  // namespace

SetupState setup_state_from_wire(int wire) {
    if (wire < state_code(SetupState::pairing_material_persisted) ||
        wire > state_code(SetupState::operational_health_confirmed)) {
        throw std::invalid_argument("SetupState wire integer out of range 1..18");
    }
    return static_cast<SetupState>(wire);
}

SetupCursor prepare_is_paired_commit(SetupCursor cursor, bool explicit_confirmation) {
    if (!explicit_confirmation || cursor.state != SetupState::ready_to_commit_is_paired ||
        cursor.is_paired_intent) {
        throw std::invalid_argument("invalid preconditions for prepare_is_paired_commit");
    }
    cursor.is_paired_intent = true;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor clear_is_paired_intent(SetupCursor cursor, bool explicit_retry) {
    if (!explicit_retry || cursor.state != SetupState::ready_to_commit_is_paired ||
        !cursor.is_paired_intent) {
        throw std::invalid_argument("invalid preconditions for clear_is_paired_intent");
    }
    cursor.is_paired_intent = false;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor confirm_is_paired_commit(SetupCursor cursor, bool explicit_confirmation) {
    if (!explicit_confirmation || cursor.state != SetupState::ready_to_commit_is_paired ||
        !cursor.is_paired_intent) {
        throw std::invalid_argument("invalid preconditions for confirm_is_paired_commit");
    }
    cursor.state = SetupState::is_paired_committed;
    cursor.is_paired_intent = false;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor advance_setup(SetupCursor cursor, SetupState next) {
    if (!is_valid_state(next) || is_direct_entry_blocked(next)) {
        throw std::invalid_argument("direct entry to target SetupState is not allowed");
    }
    if (state_code(next) != state_code(cursor.state) + 1) {
        throw std::invalid_argument("SetupState advance must step by exactly +1");
    }
    if (state_code(next) >= state_code(SetupState::network_relay_prelude) &&
        !cursor.addresses_confirmed) {
        throw std::invalid_argument("addresses_confirmed required at or above network_relay_prelude");
    }
    if (state_code(next) >= state_code(SetupState::ids_control_ready) &&
        !cursor.ids_auth_consumed) {
        throw std::invalid_argument("ids_auth_consumed required at or above ids_control_ready");
    }
    cursor.state = next;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor advance_observed_setup(SetupCursor cursor, SetupState next) {
    if (!is_valid_state(next)) {
        throw std::invalid_argument("invalid target SetupState");
    }
    if (state_code(next) < state_code(SetupState::activation_confirmed)) {
        throw std::invalid_argument("advance_observed_setup requires target >= activation_confirmed");
    }
    if (next != SetupState::activation_confirmed && !cursor.observed_setup) {
        throw std::invalid_argument("advance_observed_setup requires observed_setup after activation_confirmed");
    }
    cursor = advance_setup(cursor, next);
    cursor.observed_setup = true;
    return cursor;
}

SetupCursor redrive_activation(SetupCursor cursor) {
    if (state_code(cursor.state) < state_code(SetupState::activation_confirmed)) {
        throw std::invalid_argument("redrive_activation requires state >= activation_confirmed");
    }
    cursor.state = SetupState::is_paired_committed;
    cursor.is_paired_intent = false;
    cursor.observed_setup = false;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor record_smp_bond(SetupCursor cursor) {
    if (cursor.state != SetupState::pairing_material_persisted) {
        throw std::invalid_argument("record_smp_bond requires state == pairing_material_persisted");
    }
    cursor.state = SetupState::smp_bonded_raw;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor negotiate_network_relay_prelude(SetupCursor cursor, RelayRole role) {
    if (role == RelayRole::none) {
        throw std::invalid_argument("negotiate_network_relay_prelude requires non-none RelayRole");
    }
    const int cur = state_code(cursor.state);
    const bool valid_origin = (cur >= state_code(SetupState::smp_bonded_raw) &&
                               cur <= state_code(SetupState::stock_encrypted_reconnect)) ||
                              cur >= state_code(SetupState::network_relay_prelude);
    if (!valid_origin) {
        throw std::invalid_argument("invalid SetupState for negotiate_network_relay_prelude");
    }

    if (!(cursor.addresses_confirmed && cursor.relay_role != RelayRole::none)) {
        cursor.relay_role = role;
    }
    cursor.addresses_confirmed = cursor.addresses_confirmed || (role == RelayRole::responder);
    cursor.state = static_cast<SetupState>(
        std::max(cur, state_code(SetupState::network_relay_prelude)));
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor pin_local_role(SetupCursor cursor, RelayRole role) {
    if (role == RelayRole::none || !cursor.addresses_confirmed ||
        cursor.relay_role == RelayRole::none) {
        throw std::invalid_argument("invalid preconditions for pin_local_role");
    }
    if (role == cursor.relay_role) {
        return cursor;
    }
    cursor.relay_role = role;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor establish_class_d(SetupCursor cursor, bool responder_quartet) {
    if (state_code(cursor.state) >= state_code(SetupState::class_d_established)) {
        return cursor;
    }
    if (cursor.state != SetupState::network_relay_prelude ||
        cursor.relay_role == RelayRole::none) {
        throw std::invalid_argument("establish_class_d requires network_relay_prelude and relay_role");
    }
    if (cursor.relay_role == RelayRole::initiator && !responder_quartet &&
        !cursor.addresses_confirmed) {
        throw std::invalid_argument("initiator requires responder_quartet or confirmed addresses");
    }
    if (cursor.relay_role != RelayRole::initiator && responder_quartet) {
        throw std::invalid_argument("responder_quartet only valid when local role is initiator");
    }
    cursor.addresses_confirmed = true;
    cursor.state = SetupState::class_d_established;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor mark_ids_authentication_accepted(SetupCursor cursor) {
    if (cursor.state != SetupState::class_c_established || !cursor.addresses_confirmed ||
        cursor.ids_auth_consumed) {
        throw std::invalid_argument("invalid preconditions for mark_ids_authentication_accepted");
    }
    cursor.ids_auth_consumed = true;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor attach_peer_sps_metadata(SetupCursor cursor) {
    if (state_code(cursor.state) < state_code(SetupState::class_c_established)) {
        throw std::invalid_argument("attach_peer_sps_metadata requires state >= class_c_established");
    }
    cursor.peer_sps_metadata_attached = true;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor mark_ids_device_info_exchanged(SetupCursor cursor) {
    if (cursor.ids_device_info_exchanged ||
        state_code(cursor.state) < state_code(SetupState::ids_control_ready)) {
        throw std::invalid_argument("invalid preconditions for mark_ids_device_info_exchanged");
    }
    cursor.ids_device_info_exchanged = true;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor revalidate_legacy_setup(SetupCursor cursor) {
    if (cursor.observed_setup ||
        state_code(cursor.state) < state_code(SetupState::activation_confirmed)) {
        throw std::invalid_argument("revalidate_legacy_setup requires !observed_setup and state >= 13");
    }
    cursor.state = SetupState::is_paired_committed;
    cursor.is_paired_intent = false;
    cursor.observed_setup = false;
    bump_and_normalize(cursor);
    return cursor;
}

SetupCursor redrive_initial_sync(SetupCursor cursor) {
    if (state_code(cursor.state) < state_code(SetupState::activation_confirmed)) {
        throw std::invalid_argument("redrive_initial_sync requires state >= activation_confirmed");
    }
    cursor.state = SetupState::activation_confirmed;
    cursor.is_paired_intent = false;
    bump_and_normalize(cursor);
    return cursor;
}

}  // namespace aw
