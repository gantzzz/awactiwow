#include "aw/ids_policy.hpp"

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

// Service names taken verbatim from the 2026-11-16 live runs.
void test_critical_services() {
    check(aw::ids_ack_is_critical("com.apple.private.alloy.pbbridge", ""),
          "pbbridge carries the activation permit and must be acknowledged");
    check(aw::ids_ack_is_critical("com.apple.private.alloy.bluetoothregistryclassc", ""),
          "Class-C NanoRegistry must be acknowledged");
    check(aw::ids_ack_is_critical("com.apple.private.alloy.bluetoothregistry", ""),
          "the registry alias must be acknowledged");
    check(aw::ids_ack_is_critical("com.apple.private.alloy.pairedsync", ""),
          "the initial-sync publication must be acknowledged");
    check(aw::ids_ack_is_critical("com.apple.private.alloy.timesync", ""),
          "the clock answer must be acknowledged");
    check(aw::ids_ack_is_critical("com.apple.private.alloy.idscredentials", ""),
          "the device identity exchange must be acknowledged");
    check(aw::ids_ack_is_critical("com.apple.private.alloy.activation", ""),
          "any activation service must be acknowledged");
    check(aw::ids_ack_is_critical("com.apple.private.alloy.accountssync", ""),
          "accountssync replies must be acknowledged");
}

void test_urgent_lanes() {
    check(aw::ids_ack_is_critical("", "idstest/localdelivery/UTunDelivery-Default-Urgent-C"),
          "the Urgent-C registry lane must be acknowledged");
    check(aw::ids_ack_is_critical("", "idstest/localdelivery/UTunDelivery-Default-Urgent-D"),
          "the Urgent-D registry lane must be acknowledged");
    check(!aw::ids_ack_is_critical("", "idstest/localdelivery/UTunDelivery-Default-UrgentCloud-C"),
          "the Cloud lane is not a registry lane");
}

// The exact services whose ACK flood filled the ERTM window on hardware.
void test_coasting_services() {
    const char* coasting[] = {
        "com.apple.private.alloy.mediaremote.v2",
        "com.apple.private.alloy.cmsession",
        "com.apple.private.alloy.donotdisturb",
        "com.apple.private.alloy.phonecontinuity",
        "com.apple.private.alloy.preferencessync",
        "com.apple.private.alloy.location.fencehandoff",
        "com.apple.private.alloy.thumper.settings",
        "com.apple.private.alloy.airtraffic",
        "com.apple.private.alloy.sharing.paireddevice",
    };
    for (const char* service : coasting) {
        check(!aw::ids_ack_is_critical(service, "idstest/localdelivery/UTunDelivery-Default-Default-C"),
              "high-fanout services coast instead of flooding the window");
    }
    check(!aw::ids_ack_is_critical("", ""), "an unknown service is not critical");
}

// 2026-11-17: deferring at the first busy window (outstanding>=3) starved every
// non-critical lane for the whole session; the Watch's resource transfers stall
// without acknowledgements. Defer only near real pressure.
void test_ack_defer_thresholds() {
    check(!aw::ids_ack_defers_under_pressure(0, 0), "a quiet window sends acks");
    check(!aw::ids_ack_defers_under_pressure(0, 11), "eleven outstanding frames keep acks flowing");
    check(aw::ids_ack_defers_under_pressure(0, 12), "twelve outstanding frames defer the ack");
    check(!aw::ids_ack_defers_under_pressure(3, 0), "three queued SDUs keep acks flowing");
    check(aw::ids_ack_defers_under_pressure(4, 0), "four queued SDUs defer the ack");
}

}  // namespace

int main() {
    test_critical_services();
    test_urgent_lanes();
    test_coasting_services();
    test_ack_defer_thresholds();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "ids policy ok\n";
    return 0;
}
