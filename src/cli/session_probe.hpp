#pragma once

#include "aw/bond_record.hpp"
#include "aw/hci_transport.hpp"
#include "aw/pairing_record.hpp"
#include "cli/linux_hci_helpers.hpp"

#include <array>
#include <cstdint>
#include <memory>

namespace aw::cli {

/// Runs the full LE/L2CAP/IKE/IDS Watch pairing, activation, or resumed session state machine.
int run_probe(std::uint16_t adapter_index, std::array<std::uint8_t, 6> address, std::uint8_t peer_type,
              std::uint8_t own_type, const std::array<std::uint8_t, 12>* setup_binding, bool enter_pin,
              std::unique_ptr<aw::LinuxHciTransport> preopened = nullptr,
              const aw::BondRecord* resume_bond = nullptr,
              const aw::PairingRecord* resume_record = nullptr,
              const AppStoreRun* appstore_run = nullptr);

}  // namespace aw::cli
