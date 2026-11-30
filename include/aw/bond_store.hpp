#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "aw/bond_record.hpp"

namespace aw {

// Durable bond storage. The AWB1 record is plaintext by design, so it is
// sealed with AES-256-GCM under a machine-local key before it touches disk.
// Layout: magic "AWB2", version 1, 12-byte nonce, 75-byte ciphertext,
// 16-byte tag. The magic and version are authenticated as associated data.
struct BondStoreKey {
    std::array<std::uint8_t, 32> bytes{};
};

// Reads a 32-byte key from path, or creates one with 0600 permissions.
// Throws when the file exists with the wrong length or cannot be created.
[[nodiscard]] BondStoreKey load_or_create_bond_key(const std::string& path);

// Seals and writes the record atomically (temporary file plus rename).
void save_bond(const std::string& path, const BondStoreKey& key, const BondRecord& record);

// Returns nullopt when the file is absent. Throws on a wrong magic, version
// or authentication tag: a tampered record must never be used.
[[nodiscard]] std::optional<BondRecord> load_bond(const std::string& path, const BondStoreKey& key);

}  // namespace aw
