#pragma once

#include <vector>

namespace aw {

// Host-side order after the local isPaired commit. Sends that do not depend
// on each other leave together. Normal is never queued before a confirmed
// activation, and initial sync is never queued before Normal. A permit sent
// again after the session is not a new stage. This cursor does not open a
// socket or build an HTTP body.
enum class SetupAction {
    pairing_mode_normal,
    computed_time_zone,
    language_and_locale,
    activation_permit,
    activation_https,
    send_activation_data,
    pbbridge_normal,
    prepare_initial_sync,
    send_paired_sync_completion,
    checkpoint_is_setup_confirmed,
    checkpoint_paired_sync_complete,
    send_ids_setup_completed,
    checkpoint_setup_complete,
    verify_clock_visible,
};

enum class ActivationStage {
    not_started,
    permit_pending,
    waiting_session,
    session_https,
    session_data,
    waiting_activation,
    activation_https,
    activation_data,
    waiting_outcome,
    confirmed,
};

enum class ActivationRequest { session, activation };

struct SetupDrive {
    bool pairing_mode_queued = false;
    bool pairing_mode_sent = false;
    bool time_zone_queued = false;
    bool time_zone_sent = false;
    bool language_queued = false;
    bool language_sent = false;
    bool language_complete = false;
    bool activation_confirmed = false;
    ActivationStage stage = ActivationStage::not_started;
    int attempt = 0;
    bool normal_queued = false;
    bool normal_sent = false;
    bool sync_queued = false;
    bool sync_prepared = false;
    // Post-activation closure (reference appendProgressActionsMutable).
    bool is_setup_observed = false;
    bool is_setup_confirmed = false;
    bool paired_sync_queued = false;
    bool paired_sync_sent = false;
    bool paired_sync_observed = false;
    bool paired_sync_complete = false;
    bool ids_setup_completed = false;
    bool setup_complete = false;
    bool clock_wait_queued = false;
    // Language applied after a Watch relaunch before activation finished:
    // Normal and the permit are re-asserted before activation continues.
    bool relaunch_redrive = false;
};

struct SetupStep {
    SetupDrive drive;
    std::vector<SetupAction> actions;
};

[[nodiscard]] SetupStep resume_setup(SetupDrive drive);
[[nodiscard]] SetupStep note_pairing_mode_sent(SetupDrive drive);
[[nodiscard]] SetupStep note_time_zone_sent(SetupDrive drive);
[[nodiscard]] SetupStep note_language_sent(SetupDrive drive);
// status 1 = completedWithoutRelaunch, 2 = completedAfterRelaunch.
[[nodiscard]] SetupStep note_language_status(SetupDrive drive, int status);
[[nodiscard]] SetupStep note_permit_sent(SetupDrive drive);
[[nodiscard]] SetupStep note_watch_activation_request(SetupDrive drive, ActivationRequest request);
[[nodiscard]] SetupStep note_activation_https_ok(SetupDrive drive, ActivationRequest request);
[[nodiscard]] SetupStep note_activation_data_sent(SetupDrive drive, ActivationRequest request);
[[nodiscard]] SetupStep note_activation_confirmed(SetupDrive drive);
[[nodiscard]] SetupStep note_pbbridge_normal_sent(SetupDrive drive);
[[nodiscard]] SetupStep note_initial_sync_prepared(SetupDrive drive);
// The Watch published the isSetup property (properties-changed or property
// response): the IS_SETUP_CONFIRMED checkpoint becomes due.
[[nodiscard]] SetupStep note_is_setup_observed(SetupDrive drive);
[[nodiscard]] SetupStep note_is_setup_checkpoint(SetupDrive drive);
// The peer published complete PairedSync progress (3/100/3).
[[nodiscard]] SetupStep note_paired_sync_observed(SetupDrive drive);
[[nodiscard]] SetupStep note_paired_sync_completion_sent(SetupDrive drive);
[[nodiscard]] SetupStep note_paired_sync_checkpoint(SetupDrive drive);
[[nodiscard]] SetupStep note_ids_setup_completed(SetupDrive drive);
[[nodiscard]] SetupStep note_setup_checkpoint(SetupDrive drive);
[[nodiscard]] SetupStep note_clock_wait_started(SetupDrive drive);

}  // namespace aw
