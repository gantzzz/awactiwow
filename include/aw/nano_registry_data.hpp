#pragma once

#include <cstddef>

namespace aw {

// Phone-side NanoRegistry Capabilities UUID set and the full-snapshot
// wire-protocol property-name order for watchOS/iOS 26.6 (23G71)
// NanoRegistry snapshots. The UUID strings are canonical lowercase.
extern const char* const kPhoneCapabilityUuidStrings[];
extern const std::size_t kPhoneCapabilityUuidCount;
extern const char* const kPhonePropertyNameStrings[];
extern const std::size_t kPhonePropertyNameCount;

}  // namespace aw
