#include "aw/mac_transport.hpp"

namespace aw {

MacTransportReport inspect_mac_transports() {
    MacTransportReport report;
    report.builtin_usable = false;
    report.builtin_refusal =
        "This host is not macOS. A live controller uses Linux HCI_CHANNEL_USER on an adapter "
        "that has been explicitly released.";
    return report;
}

}  // namespace aw
