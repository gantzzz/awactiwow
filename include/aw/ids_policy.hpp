#pragma once

#include <cstddef>
#include <string_view>

namespace aw {

// Which inbound IDS application services must be acknowledged even when the
// ERTM transmit window is under back-pressure.
//
// Live 2026-11-16 (16:36 and 16:53): the Watch fans out a dozen IDS services
// during setup and one ACK per inbound frame filled the ERTM window
// (pending=193..269). The Watch then terminated the link with HCI reason
// 0x13 ("remote user terminated") and activation never started.
//
// The activation path needs exact acknowledgements on:
//   - com.apple.private.alloy.pbbridge            (activation permits, status)
//   - com.apple.private.alloy.bluetoothregistry*  (NanoRegistry Class-C/D)
//   - com.apple.private.alloy.pairedsync          (initial-sync publication)
//   - com.apple.private.alloy.timesync            (clock answer)
//   - com.apple.private.alloy.idscredentials      (device identity)
//   - com.apple.private.alloy.accountssync         (correlated account RPC)
//   - any service carrying the word "activation"
//   - the two Urgent UTun lanes (they carry the NanoRegistry exchange)
// Everything else (mediaremote, cmsession, phonecontinuity, preferencessync,
// location.fencehandoff, thumper.settings, ...) may coast: their senders
// back off instead of flooding our window.
bool ids_ack_is_critical(std::string_view service, std::string_view utun_lane);

// True when a non-critical lane's application ACK should be deferred to keep
// the ERTM window clear. Defer only near real pressure - a pending backlog or
// most of the 32-frame transmit window occupied - so a merely busy window
// never starves the Watch's resource transfers of acknowledgements (live
// 2026-11-17: the old gate deferred almost every ACK for the whole session).
[[nodiscard]] bool ids_ack_defers_under_pressure(std::size_t pending_sdus, std::size_t outstanding_frames);

}  // namespace aw
