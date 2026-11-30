#pragma once

#include <optional>
#include <string>
#include <vector>

#include "aw/bond_store.hpp"
#include "aw/pairing_notify.hpp"

namespace aw {

// The companion identity a Watch has already accepted. Saved right after SMP,
// so a later session can present the same Class-C/Class-D keys and inner
// addresses instead of repeating the PIN, the OOB exchange and the bond.
//
// The LE-SC OOB material is deliberately absent: it is single-use and only
// belongs to the pairing session that created it.
struct PairingRecord {
    LocalPairingMaterial::Snapshot material;
    std::vector<std::uint8_t> peer_class_d_keys;
    std::vector<std::uint8_t> peer_class_c_keys;
    std::vector<std::uint8_t> peer_identity;
};

// Sealed under the same machine-local key as the bond. Layout: magic "AWP1",
// version 1, 12-byte nonce, ciphertext, 16-byte tag.
void save_pairing_record(const std::string& path, const BondStoreKey& key, const PairingRecord& record);

// Returns nullopt when the file is absent. Throws on a wrong magic, version or
// authentication tag: a tampered record must never reach the wire.
[[nodiscard]] std::optional<PairingRecord> load_pairing_record(const std::string& path, const BondStoreKey& key);

}  // namespace aw
