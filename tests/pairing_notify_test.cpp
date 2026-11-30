#include "aw/oob.hpp"
#include "aw/pairing_notify.hpp"
#include "aw/relay_pairing.hpp"
#include "aw/smp_crypto.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
template <typename F>
void rejects(F callback, std::string_view name) {
    try {
        callback();
        check(false, name);
    } catch (const std::exception&) {}
}
}  // namespace

int main() {
    auto relay = aw::RelayPairingMaterial::generate();
    check(relay->identity_payload().size() == aw::RelayPairingMaterial::identity_payload_length, "identity payload");
    const auto keys = relay->class_d_public_keys();
    check(keys.size() == 70 && keys[0] == 1 && keys[2] == 32 && keys[35] == 2 && keys[37] == 32,
          "modern public-key NRTLV");

    auto local = aw::LocalPairingMaterial::generate();
    auto plain = local->notify_plaintext();
    check(local->notify_types().size() == 14 && local->notify_types().front() == aw::kNotifyBluetoothOob,
          "local batch lists fourteen notifies");
    auto decoded = aw::decode_notify_payloads(41, plain);
    check(decoded.size() == 14, "plaintext decodes to fourteen notifies");
    auto peer = aw::parse_peer_pairing_notifies(decoded);
    check(peer.summary.device_name == "iPhone" && peer.summary.build_version == "23G71" &&
              peer.summary.protocol_version == 24 && peer.summary.device_type == 1 && peer.summary.always_on_wifi &&
              peer.summary.has_ids_device_id && peer.bluetooth_oob.size() == 34 && peer.identity.size() == 48 &&
              peer.class_d_keys.size() == 70 && peer.class_c_keys.size() == 70,
          "peer batch keeps the companion profile and required lengths");
    auto repeated = decoded;
    repeated.push_back(decoded.front());
    rejects([&] { (void)aw::parse_peer_pairing_notifies(repeated); }, "a repeated OOB notify is rejected");
    rejects([&] { (void)aw::decode_notify_payloads(0, plain); }, "a non-notify chain is rejected");

    auto smp_material = aw::LocalPairingMaterial::generate();
    auto exposed_randomizer = smp_material->local_oob_randomizer();
    auto smp_plain = smp_material->notify_plaintext();
    auto smp_batch = aw::decode_notify_payloads(41, smp_plain);
    check(smp_batch.size() == 14 && smp_batch.front().type == aw::kNotifyBluetoothOob,
          "local batch keeps the OOB notify first");
    auto batch_oob = aw::AppleLeScOobData::parse(smp_batch.front().data);
    auto batch_randomizer = batch_oob->randomizer_for_android();
    auto batch_confirmation = batch_oob->confirmation_for_android();
    check(std::equal(exposed_randomizer.begin(), exposed_randomizer.end(), batch_randomizer.begin()),
          "exposed OOB randomizer matches the batch record");
    auto oob_key = smp_material->take_oob_key();
    const auto oob_public = oob_key.public_key();
    const auto derived_confirmation = aw::smp_crypto::f4(std::span<const std::uint8_t, 32>(oob_public.data(), 32),
                                                         std::span<const std::uint8_t, 32>(oob_public.data(), 32),
                                                         exposed_randomizer, 0);
    check(std::equal(derived_confirmation.begin(), derived_confirmation.end(), batch_confirmation.begin()),
          "exposed OOB key matches the sent confirmation");
    rejects([&] { (void)smp_material->take_oob_key(); }, "the OOB key can be taken only once");
    batch_oob->destroy();
    for (auto& notify : smp_batch) {
        if (!notify.data.empty()) OPENSSL_cleanse(notify.data.data(), notify.data.size());
    }
    if (!smp_plain.empty()) OPENSSL_cleanse(smp_plain.data(), smp_plain.size());
    if (!batch_randomizer.empty()) OPENSSL_cleanse(batch_randomizer.data(), batch_randomizer.size());
    if (!batch_confirmation.empty()) OPENSSL_cleanse(batch_confirmation.data(), batch_confirmation.size());
    if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
    if (!peer.bluetooth_oob.empty()) OPENSSL_cleanse(peer.bluetooth_oob.data(), peer.bluetooth_oob.size());
    if (failures == 0) std::cout << "pairing notify ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
