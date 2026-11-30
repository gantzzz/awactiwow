#include "aw/pairing_record.hpp"
#include "aw/bond_store.hpp"

#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <iostream>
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
    char buffer[96];
    std::snprintf(buffer, sizeof(buffer), "/tmp/aw-pairing-%d-%s",
                  static_cast<int>(::getpid()), suffix.c_str());
    return buffer;
}
}  // namespace

int main() {
    const auto key_path = temporary_path("key");
    const auto record_path = temporary_path("record");
    ::unlink(key_path.c_str());
    ::unlink(record_path.c_str());

    {
        const auto key = aw::load_or_create_bond_key(key_path);
        aw::PairingRecord record;
        record.material.relay.uuid = seq<16>(0x10);
        record.material.relay.identity_x25519_private = seq<32>(0x20);
        record.material.relay.class_d_ed25519_private = seq<32>(0x40);
        record.material.relay.class_d_x25519_private = seq<32>(0x60);
        record.material.relay.class_c_ed25519_private = seq<32>(0x80);
        record.material.relay.class_c_x25519_private = seq<32>(0xa0);
        record.material.addresses.initiator_class_d = seq<16>(0x01);
        record.material.addresses.responder_class_d = seq<16>(0x11);
        record.material.addresses.initiator_class_c = seq<16>(0x21);
        record.material.addresses.responder_class_c = seq<16>(0x31);
        record.material.ids_device_id = "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";
        record.peer_class_d_keys = {1, 2, 3, 4, 5};
        record.peer_class_c_keys = {6, 7, 8};
        record.peer_identity = {9, 10};
        aw::save_pairing_record(record_path, key, record);
    }

    const auto key = aw::load_or_create_bond_key(key_path);
    const auto loaded = aw::load_pairing_record(record_path, key);
    check(loaded.has_value(), "a saved pairing record loads");
    if (loaded) {
        check(loaded->material.relay.uuid == seq<16>(0x10), "the relay uuid round trips");
        check(loaded->material.relay.class_d_ed25519_private == seq<32>(0x40), "the Class-D key round trips");
        check(loaded->material.relay.class_c_x25519_private == seq<32>(0xa0), "the Class-C key round trips");
        check(loaded->material.addresses.responder_class_c == seq<16>(0x31), "an inner address round trips");
        check(loaded->material.ids_device_id == "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0", "the IDS device id round trips");
        check(loaded->peer_class_d_keys == std::vector<std::uint8_t>({1, 2, 3, 4, 5}), "the peer Class-D keys round trip");
        check(loaded->peer_identity == std::vector<std::uint8_t>({9, 10}), "the peer identity round trips");
        check(loaded->material.relay.class_d_ed25519_private != seq<32>(0x41), "distinct fields stay distinct");
    }
    check(!aw::load_pairing_record(temporary_path("absent"), key).has_value(), "an absent record reports nothing");

    // A single flipped byte must fail authentication, not load silently.
    {
        std::FILE* file = std::fopen(record_path.c_str(), "r+b");
        check(file != nullptr, "the record opens for tampering");
        if (file != nullptr) {
            std::fseek(file, 20, SEEK_SET);
            const int byte = std::fgetc(file);
            std::fseek(file, 20, SEEK_SET);
            std::fputc(byte ^ 0x01, file);
            std::fclose(file);
        }
        bool rejected = false;
        try {
            (void)aw::load_pairing_record(record_path, key);
        } catch (const std::exception&) {
            rejected = true;
        }
        check(rejected, "a tampered record is rejected");
    }

    ::unlink(key_path.c_str());
    ::unlink(record_path.c_str());
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
