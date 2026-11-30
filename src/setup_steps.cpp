#include "aw/setup_steps.hpp"

#include <limits>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

void recompute(SetupDrive& drive, std::vector<SetupAction>& actions) {
    if (!drive.activation_confirmed) {
        return;
    }

    if (!drive.language_complete && !drive.language_sent && !drive.language_queued) {
        drive.language_queued = true;
        actions.push_back(SetupAction::language_and_locale);
    }

    if (drive.language_complete && !drive.normal_sent && !drive.normal_queued) {
        drive.normal_queued = true;
        actions.push_back(SetupAction::pbbridge_normal);
    }

    if (drive.language_complete && drive.normal_sent && !drive.sync_prepared) {
        if (!drive.sync_queued) {
            drive.sync_queued = true;
            actions.push_back(SetupAction::prepare_initial_sync);
        }
        return;
    }

    if (drive.is_setup_observed && !drive.is_setup_confirmed) {
        actions.push_back(SetupAction::checkpoint_is_setup_confirmed);
        return;
    }

    if (drive.is_setup_confirmed && drive.paired_sync_observed && !drive.paired_sync_complete) {
        actions.push_back(SetupAction::checkpoint_paired_sync_complete);
        return;
    }

    if (!drive.paired_sync_complete && drive.language_complete && drive.sync_prepared &&
        drive.normal_sent && drive.time_zone_sent && !drive.paired_sync_sent &&
        !drive.paired_sync_queued) {
        drive.paired_sync_queued = true;
        actions.push_back(SetupAction::send_paired_sync_completion);
    }

    if (drive.paired_sync_complete && !drive.ids_setup_completed) {
        actions.push_back(SetupAction::send_ids_setup_completed);
        return;
    }

    if (drive.ids_setup_completed && !drive.setup_complete) {
        actions.push_back(SetupAction::checkpoint_setup_complete);
        return;
    }

    if (drive.setup_complete && !drive.clock_wait_queued) {
        drive.clock_wait_queued = true;
        actions.push_back(SetupAction::verify_clock_visible);
    }
}

SetupStep finish_recompute(SetupDrive drive) {
    std::vector<SetupAction> actions;
    recompute(drive, actions);
    return SetupStep{drive, actions};
}

}  // namespace

SetupStep resume_setup(SetupDrive drive) {
    std::vector<SetupAction> actions;

    if (!drive.pairing_mode_sent && !drive.pairing_mode_queued) {
        drive.pairing_mode_queued = true;
        actions.push_back(SetupAction::pairing_mode_normal);
    }
    if (!drive.time_zone_sent && !drive.time_zone_queued) {
        drive.time_zone_queued = true;
        actions.push_back(SetupAction::computed_time_zone);
    }
    if (!drive.language_complete && !drive.language_sent && !drive.language_queued) {
        drive.language_queued = true;
        actions.push_back(SetupAction::language_and_locale);
    }

    if (!drive.activation_confirmed && drive.stage == ActivationStage::not_started) {
        if (drive.attempt == std::numeric_limits<int>::max()) {
            throw std::invalid_argument("SetupDrive attempt overflow");
        }
        ++drive.attempt;
        drive.stage = ActivationStage::permit_pending;
        actions.push_back(SetupAction::activation_permit);
    }

    recompute(drive, actions);
    return SetupStep{drive, actions};
}

SetupStep note_pairing_mode_sent(SetupDrive drive) {
    if (!drive.pairing_mode_queued || drive.pairing_mode_sent) {
        throw std::invalid_argument("invalid state for note_pairing_mode_sent");
    }
    drive.pairing_mode_sent = true;
    return finish_recompute(drive);
}

SetupStep note_time_zone_sent(SetupDrive drive) {
    if (!drive.time_zone_queued || drive.time_zone_sent) {
        throw std::invalid_argument("invalid state for note_time_zone_sent");
    }
    drive.time_zone_sent = true;
    return finish_recompute(drive);
}

SetupStep note_language_sent(SetupDrive drive) {
    if (!drive.language_queued || drive.language_sent) {
        throw std::invalid_argument("invalid state for note_language_sent");
    }
    drive.language_sent = true;
    return SetupStep{drive, {}};
}

SetupStep note_language_status(SetupDrive drive, int status) {
    if (drive.language_complete || (status != 1 && status != 2)) {
        throw std::invalid_argument("invalid state or status for note_language_status");
    }
    drive.language_complete = true;
    if (status == 2 && !drive.activation_confirmed) {
        if (drive.attempt == std::numeric_limits<int>::max()) {
            throw std::invalid_argument("SetupDrive attempt overflow");
        }
        drive.relaunch_redrive = true;
        drive.normal_sent = false;
        drive.normal_queued = true;
        drive.stage = ActivationStage::permit_pending;
        ++drive.attempt;
        return SetupStep{drive, {SetupAction::pbbridge_normal, SetupAction::activation_permit}};
    }
    return finish_recompute(drive);
}

SetupStep note_permit_sent(SetupDrive drive) {
    if (drive.stage == ActivationStage::waiting_activation) {
        return SetupStep{drive, {}};
    }
    if (drive.stage != ActivationStage::permit_pending) {
        throw std::invalid_argument("note_permit_sent requires permit_pending or waiting_activation");
    }
    drive.stage = ActivationStage::waiting_session;
    return SetupStep{drive, {}};
}

SetupStep note_watch_activation_request(SetupDrive drive, ActivationRequest request) {
    if (request == ActivationRequest::session &&
        drive.stage == ActivationStage::waiting_session) {
        drive.stage = ActivationStage::session_https;
        return SetupStep{drive, {SetupAction::activation_https}};
    }
    if (request == ActivationRequest::activation &&
        drive.stage == ActivationStage::waiting_activation) {
        drive.stage = ActivationStage::activation_https;
        return SetupStep{drive, {SetupAction::activation_https}};
    }
    throw std::invalid_argument("invalid stage for note_watch_activation_request");
}

SetupStep note_activation_https_ok(SetupDrive drive, ActivationRequest request) {
    if (request == ActivationRequest::session &&
        drive.stage == ActivationStage::session_https) {
        drive.stage = ActivationStage::session_data;
        return SetupStep{drive, {SetupAction::send_activation_data}};
    }
    if (request == ActivationRequest::activation &&
        drive.stage == ActivationStage::activation_https) {
        drive.stage = ActivationStage::activation_data;
        return SetupStep{drive, {SetupAction::send_activation_data}};
    }
    throw std::invalid_argument("invalid stage for note_activation_https_ok");
}

SetupStep note_activation_data_sent(SetupDrive drive, ActivationRequest request) {
    if (request == ActivationRequest::session &&
        drive.stage == ActivationStage::session_data) {
        drive.stage = ActivationStage::waiting_activation;
        return SetupStep{drive, {SetupAction::activation_permit}};
    }
    if (request == ActivationRequest::activation &&
        drive.stage == ActivationStage::activation_data) {
        drive.stage = ActivationStage::waiting_outcome;
        return SetupStep{drive, {}};
    }
    throw std::invalid_argument("invalid stage for note_activation_data_sent");
}

SetupStep note_activation_confirmed(SetupDrive drive) {
    if (drive.activation_confirmed) {
        return SetupStep{drive, {}};
    }
    if (drive.stage != ActivationStage::waiting_outcome &&
        drive.stage != ActivationStage::waiting_activation &&
        drive.stage != ActivationStage::waiting_session) {
        throw std::invalid_argument("invalid stage for note_activation_confirmed");
    }
    drive.stage = ActivationStage::confirmed;
    drive.activation_confirmed = true;
    return finish_recompute(drive);
}

SetupStep note_pbbridge_normal_sent(SetupDrive drive) {
    if (!drive.normal_queued || drive.normal_sent) {
        throw std::invalid_argument("invalid state for note_pbbridge_normal_sent");
    }
    drive.normal_sent = true;
    return finish_recompute(drive);
}

SetupStep note_initial_sync_prepared(SetupDrive drive) {
    if (!drive.sync_queued || drive.sync_prepared) {
        throw std::invalid_argument("invalid state for note_initial_sync_prepared");
    }
    drive.sync_prepared = true;
    return finish_recompute(drive);
}

SetupStep note_is_setup_observed(SetupDrive drive) {
    if (drive.is_setup_observed) {
        return SetupStep{drive, {}};
    }
    drive.is_setup_observed = true;
    return finish_recompute(drive);
}

SetupStep note_is_setup_checkpoint(SetupDrive drive) {
    if (!drive.is_setup_observed || drive.is_setup_confirmed) {
        throw std::invalid_argument("invalid state for note_is_setup_checkpoint");
    }
    drive.is_setup_confirmed = true;
    return finish_recompute(drive);
}

SetupStep note_paired_sync_observed(SetupDrive drive) {
    if (drive.paired_sync_observed) {
        return SetupStep{drive, {}};
    }
    drive.paired_sync_observed = true;
    return finish_recompute(drive);
}

SetupStep note_paired_sync_completion_sent(SetupDrive drive) {
    if (!drive.paired_sync_queued || drive.paired_sync_sent) {
        throw std::invalid_argument("invalid state for note_paired_sync_completion_sent");
    }
    drive.paired_sync_sent = true;
    return finish_recompute(drive);
}

SetupStep note_paired_sync_checkpoint(SetupDrive drive) {
    if (!drive.is_setup_confirmed || !drive.paired_sync_observed || drive.paired_sync_complete) {
        throw std::invalid_argument("invalid state for note_paired_sync_checkpoint");
    }
    drive.paired_sync_complete = true;
    return finish_recompute(drive);
}

SetupStep note_ids_setup_completed(SetupDrive drive) {
    if (!drive.paired_sync_complete || drive.ids_setup_completed) {
        throw std::invalid_argument("invalid state for note_ids_setup_completed");
    }
    drive.ids_setup_completed = true;
    return finish_recompute(drive);
}

SetupStep note_setup_checkpoint(SetupDrive drive) {
    if (!drive.ids_setup_completed || drive.setup_complete) {
        throw std::invalid_argument("invalid state for note_setup_checkpoint");
    }
    drive.setup_complete = true;
    return finish_recompute(drive);
}

SetupStep note_clock_wait_started(SetupDrive drive) {
    if (!drive.setup_complete || !drive.clock_wait_queued) {
        throw std::invalid_argument("invalid state for note_clock_wait_started");
    }
    return SetupStep{drive, {}};
}

}  // namespace aw
