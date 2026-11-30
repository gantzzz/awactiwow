#include "aw/setup_steps.hpp"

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

bool has(const aw::SetupStep& step, aw::SetupAction action) {
    for (const auto item : step.actions) {
        if (item == action) return true;
    }
    return false;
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
}  // namespace

int main() {
    const auto opened = aw::resume_setup({});
    check(opened.actions.size() == 4, "independent sends leave together");
    check(has(opened, aw::SetupAction::pairing_mode_normal), "class D normal is first batch");
    check(has(opened, aw::SetupAction::computed_time_zone), "time zone is first batch");
    check(has(opened, aw::SetupAction::language_and_locale), "language is first batch");
    check(has(opened, aw::SetupAction::activation_permit), "permit is first batch");
    check(!has(opened, aw::SetupAction::pbbridge_normal), "Normal waits for activation");
    check(!has(opened, aw::SetupAction::prepare_initial_sync), "sync waits for Normal");
    check(aw::resume_setup(opened.drive).actions.empty(), "resume does not repeat a queued send");
    const auto repeated = aw::note_activation_data_sent(
        aw::note_activation_https_ok(
            aw::note_watch_activation_request(aw::note_permit_sent(opened.drive).drive, aw::ActivationRequest::session).drive,
            aw::ActivationRequest::session)
            .drive,
        aw::ActivationRequest::session);
    check(aw::note_permit_sent(repeated.drive).actions.empty(), "the second permit does not move the stage");
    check(aw::note_permit_sent(repeated.drive).drive.stage == aw::ActivationStage::waiting_activation,
          "the second permit stays on the activation request");
    aw::SetupDrive completed = opened.drive;
    completed.pairing_mode_sent = true;
    completed.time_zone_sent = true;
    completed.language_complete = true;
    completed.activation_confirmed = true;
    completed.stage = aw::ActivationStage::confirmed;
    check(!has(aw::resume_setup(completed), aw::SetupAction::language_and_locale), "completed language is not sent again");
    check(has(aw::resume_setup(completed), aw::SetupAction::pbbridge_normal), "normal still follows a completed language");

    auto drive = opened.drive;
    drive = aw::note_time_zone_sent(drive).drive;
    drive = aw::note_pairing_mode_sent(drive).drive;
    drive = aw::note_language_sent(drive).drive;
    check(rejected([&] { return aw::note_language_sent(drive); }), "language send is acknowledged once");
    check(aw::note_permit_sent(drive).drive.stage == aw::ActivationStage::waiting_session, "permit waits for the watch");
    drive = aw::note_permit_sent(drive).drive;

    check(rejected([&] { return aw::note_watch_activation_request(drive, aw::ActivationRequest::activation); }),
          "activation request before the session is rejected");
    drive = aw::note_watch_activation_request(drive, aw::ActivationRequest::session).drive;
    drive = aw::note_activation_https_ok(drive, aw::ActivationRequest::session).drive;
    const auto resent = aw::note_activation_data_sent(drive, aw::ActivationRequest::session);
    check(has(resent, aw::SetupAction::activation_permit), "permit is asserted again after the session");
    check(resent.drive.stage == aw::ActivationStage::waiting_activation, "session data waits for activation");
    drive = resent.drive;
    drive = aw::note_watch_activation_request(drive, aw::ActivationRequest::activation).drive;
    drive = aw::note_activation_https_ok(drive, aw::ActivationRequest::activation).drive;
    drive = aw::note_activation_data_sent(drive, aw::ActivationRequest::activation).drive;
    const auto confirmed = aw::note_activation_confirmed(drive);
    check(confirmed.actions.empty(), "Normal still waits for the language status");

    const auto ready = aw::note_language_status(confirmed.drive, 1);
    check(ready.actions.size() == 1 && ready.actions[0] == aw::SetupAction::pbbridge_normal, "Normal precedes sync");
    const auto sync = aw::note_pbbridge_normal_sent(ready.drive);
    check(sync.actions.size() == 1 && sync.actions[0] == aw::SetupAction::prepare_initial_sync, "sync follows Normal");
    const auto published = aw::note_initial_sync_prepared(sync.drive);
    check(published.actions.size() == 1 && published.actions[0] == aw::SetupAction::send_paired_sync_completion,
          "PSY completion follows the prepared sync");
    const auto published_sent = aw::note_paired_sync_completion_sent(published.drive);
    check(published_sent.actions.empty(), "publication alone adds nothing");

    // Peer progress before the setup observation waits for the checkpoint order.
    const auto peer_first = aw::note_paired_sync_observed(published_sent.drive);
    check(peer_first.actions.empty(), "peer progress waits without isSetup");
    const auto observed = aw::note_is_setup_observed(peer_first.drive);
    check(observed.actions.size() == 1 && observed.actions[0] == aw::SetupAction::checkpoint_is_setup_confirmed,
          "isSetup requests its checkpoint");
    const auto confirmed_setup = aw::note_is_setup_checkpoint(observed.drive);
    check(confirmed_setup.actions.size() == 1 && confirmed_setup.actions[0] == aw::SetupAction::checkpoint_paired_sync_complete,
          "the observed sync advances after isSetup");
    const auto sync_done = aw::note_paired_sync_checkpoint(confirmed_setup.drive);
    check(sync_done.actions.size() == 1 && sync_done.actions[0] == aw::SetupAction::send_ids_setup_completed,
          "local IDS setup follows the sync checkpoint");
    const auto ids_done = aw::note_ids_setup_completed(sync_done.drive);
    check(ids_done.actions.size() == 1 && ids_done.actions[0] == aw::SetupAction::checkpoint_setup_complete,
          "SETUP checkpoint follows the local completion");
    const auto setup_done = aw::note_setup_checkpoint(ids_done.drive);
    check(setup_done.actions.size() == 1 && setup_done.actions[0] == aw::SetupAction::verify_clock_visible,
          "the clock observation closes the drive");
    check(aw::note_clock_wait_started(setup_done.drive).actions.empty(), "the clock wait is terminal");

    {
        // Live: the Watch's PSY progress can cross the wire milliseconds before
        // our publication is flushed. The observation is retained, not rejected.
        const auto early_progress = aw::note_paired_sync_observed(published.drive);
        check(early_progress.drive.paired_sync_observed,
              "peer progress before the publication is retained for the checkpoint");
    }
    {
        aw::SetupDrive early = opened.drive;
        const auto early_observed = aw::note_is_setup_observed(early);
        check(early_observed.actions.empty(), "an early setup observation is recorded but waits");
        check(early_observed.drive.is_setup_observed, "the early setup observation is retained");
    }

    // Watch relaunch while applying language: Normal and permit are re-asserted.
    aw::SetupDrive relaunch = opened.drive;
    relaunch = aw::note_language_sent(relaunch).drive;
    relaunch = aw::note_permit_sent(relaunch).drive;
    const auto redrive = aw::note_language_status(relaunch, 2);
    check(has(redrive, aw::SetupAction::pbbridge_normal) && has(redrive, aw::SetupAction::activation_permit),
          "relaunch re-asserts Normal and the permit");
    const auto redrive_normal = aw::note_pbbridge_normal_sent(redrive.drive);
    check(redrive_normal.actions.empty(), "relaunch Normal adds nothing before activation");
    check(aw::note_permit_sent(redrive_normal.drive).drive.stage == aw::ActivationStage::waiting_session,
          "relaunch permit waits for a fresh session");

    // An already-activated Watch answers protobuf 4 without the session
    // exchange (reference 0.2.303 path).
    aw::SetupDrive already = opened.drive;
    already = aw::note_permit_sent(already).drive;
    const auto spontaneous = aw::note_activation_confirmed(already);
    check(spontaneous.drive.activation_confirmed,
          "an already-activated Watch confirms without the session");
    const auto after_lang = aw::note_language_status(spontaneous.drive, 1);
    check(has(after_lang, aw::SetupAction::pbbridge_normal),
          "the closure continues after the spontaneous confirmation");
    check(rejected([&] {
              aw::SetupDrive early = opened.drive;
              return aw::note_activation_confirmed(early);
          }),
          "a confirmation before any permit is rejected");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "setup steps ok\n";
    return 0;
}
