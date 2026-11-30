#include "aw/bond_store.hpp"

#include <unistd.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
template <std::size_t N> std::array<std::uint8_t, N> seq(std::uint8_t first) {
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) out[i] = static_cast<std::uint8_t>(first + i);
    return out;
}
std::string temporary_path(const std::string& suffix) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "/tmp/aw-bond-%d-%s", static_cast<int>(::getpid()), suffix.c_str());
    return buffer;
}
}  // namespace

int main() {
    const auto key_path = temporary_path("key");
    const auto bond_path = temporary_path("bond");
    ::unlink(key_path.c_str());
    ::unlink(bond_path.c_str());

    const auto key = aw::load_or_create_bond_key(key_path);
    check(key.bytes != std::array<std::uint8_t, 32>{}, "a fresh key is random, not zero");
    const auto again = aw::load_or_create_bond_key(key_path);
    check(again.bytes == key.bytes, "the key is stable across loads");

    check(!aw::load_bond(bond_path, key).has_value(), "an absent record loads as empty");

    aw::BondRecord record;
    record.local_address = seq<6>(0x10);
    record.peer_connection_address_type = 1;
    record.peer_connection_address = seq<6>(0x20);
    record.peer_identity_address = seq<6>(0x30);
    record.long_term_key = seq<16>(0x40);
    record.local_identity_resolving_key = seq<16>(0x50);
    record.peer_identity_resolving_key = seq<16>(0x60);
    aw::save_bond(bond_path, key, record);

    const auto loaded = aw::load_bond(bond_path, key);
    check(loaded.has_value(), "a saved record loads");
    check(loaded->long_term_key == record.long_term_key, "the long-term key round-trips");
    check(loaded->peer_identity_address == record.peer_identity_address, "the peer identity round-trips");
    check(loaded->local_identity_resolving_key == record.local_identity_resolving_key,
          "the local IRK round-trips");

    // The plaintext must not appear on disk.
    std::FILE* file = std::fopen(bond_path.c_str(), "rb");
    check(file != nullptr, "the record file exists");
    if (file != nullptr) {
        std::array<std::uint8_t, 256> bytes{};
        const auto read = std::fread(bytes.data(), 1, bytes.size(), file);
        std::fclose(file);
        bool found = false;
        for (std::size_t i = 0; i + record.long_term_key.size() <= read; ++i) {
            if (std::equal(record.long_term_key.begin(), record.long_term_key.end(), bytes.begin() + i)) {
                found = true;
            }
        }
        check(!found, "the long-term key is not stored in the clear");
    }

    // A flipped ciphertext byte must fail closed.
    {
        std::FILE* raw = std::fopen(bond_path.c_str(), "r+b");
        check(raw != nullptr, "the record file reopens for tampering");
        if (raw != nullptr) {
            std::fseek(raw, 20, SEEK_SET);
            const int byte = std::fgetc(raw);
            std::fseek(raw, 20, SEEK_SET);
            std::fputc(byte ^ 0x01, raw);
            std::fclose(raw);
        }
        bool threw = false;
        try {
            (void)aw::load_bond(bond_path, key);
        } catch (const std::exception&) {
            threw = true;
        }
        check(threw, "a tampered record fails authentication");
    }

    // A different key must not open the record.
    aw::BondStoreKey other;
    other.bytes = seq<32>(0x90);
    bool wrong_key_threw = false;
    try {
        (void)aw::load_bond(bond_path, other);
    } catch (const std::exception&) {
        wrong_key_threw = true;
    }
    check(wrong_key_threw, "a foreign key cannot open the record");

    ::unlink(key_path.c_str());
    ::unlink(bond_path.c_str());
    if (failures != 0) {
        std::cerr << failures << " bond store checks failed\n";
        return 1;
    }
    std::cout << "bond store checks passed\n";
    return 0;
}
