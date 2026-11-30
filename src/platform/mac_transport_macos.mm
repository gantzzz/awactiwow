#include "aw/mac_transport.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

#include <string>

namespace aw {
namespace {

int cf_int(CFDictionaryRef dictionary, CFStringRef key) {
    const auto value = CFDictionaryGetValue(dictionary, key);
    if (value == nullptr || CFGetTypeID(value) != CFNumberGetTypeID()) return -1;
    int number = 0;
    if (!CFNumberGetValue(static_cast<CFNumberRef>(value), kCFNumberIntType, &number)) return -1;
    return number;
}

void read_identity(io_registry_entry_t entry, UsbBluetoothCandidate& candidate) {
    CFMutableDictionaryRef properties = nullptr;
    if (IORegistryEntryCreateCFProperties(entry, &properties, kCFAllocatorDefault, 0) != KERN_SUCCESS ||
        properties == nullptr) {
        return;
    }
    const int vendor = cf_int(properties, CFSTR("idVendor"));
    const int product = cf_int(properties, CFSTR("idProduct"));
    if (vendor >= 0) candidate.vendor = static_cast<std::uint16_t>(vendor);
    if (product >= 0) candidate.product = static_cast<std::uint16_t>(product);
    CFRelease(properties);
}

void collect_interfaces(std::vector<UsbBluetoothCandidate>& out) {
    CFMutableDictionaryRef matching = IOServiceMatching("IOUSBHostInterface");
    if (matching == nullptr) return;
    io_iterator_t interfaces = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, matching, &interfaces) != KERN_SUCCESS) return;
    io_object_t interface = 0;
    while ((interface = IOIteratorNext(interfaces)) != 0) {
        CFMutableDictionaryRef properties = nullptr;
        if (IORegistryEntryCreateCFProperties(interface, &properties, kCFAllocatorDefault, 0) == KERN_SUCCESS &&
            properties != nullptr) {
            const bool bluetooth = cf_int(properties, CFSTR("bInterfaceClass")) == 0xe0 &&
                                   cf_int(properties, CFSTR("bInterfaceSubClass")) == 0x01 &&
                                   cf_int(properties, CFSTR("bInterfaceProtocol")) == 0x01;
            CFRelease(properties);
            if (bluetooth) {
                UsbBluetoothCandidate candidate;
                io_string_t path{};
                if (IORegistryEntryGetPath(interface, kIOServicePlane, path) == KERN_SUCCESS) {
                    candidate.registry_path = path;
                }
                read_identity(interface, candidate);
                if (candidate.vendor == 0) {
                    io_registry_entry_t parent = 0;
                    if (IORegistryEntryGetParentEntry(interface, kIOServicePlane, &parent) == KERN_SUCCESS &&
                        parent != 0) {
                        read_identity(parent, candidate);
                        IOObjectRelease(parent);
                    }
                }
                if (!candidate.registry_path.empty()) out.push_back(std::move(candidate));
            }
        }
        IOObjectRelease(interface);
        if (out.size() >= 8) break;
    }
    IOObjectRelease(interfaces);
}

}  // namespace

MacTransportReport inspect_mac_transports() {
    MacTransportReport report;
    report.builtin_usable = false;
    report.builtin_refusal =
        "Built-in Bluetooth stays with bluetoothd. Raw HCI on this Mac is a stub, "
        "ScalablePipe forces encryption, and AMFI rejects the internal entitlement. "
        "This process does not claim the built-in controller. An external USB dongle "
        "is the only Mac path that avoids a Pi.";
    collect_interfaces(report.usb_candidates);
    return report;
}

}  // namespace aw
