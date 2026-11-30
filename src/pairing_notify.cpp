#include "aw/pairing_notify.hpp"

#include "aw/ike.hpp"
#include "aw/oob.hpp"
#include "aw/smp_crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::uint8_t kIkeNotifyPayloadType = 41;
constexpr std::size_t kMaxNotifyDataSize = 65527;
constexpr std::string_view kDefaultDeviceName = "iPhone";
constexpr std::string_view kDefaultBuildVersion = "23G71";
constexpr std::uint8_t kDefaultDeviceType = 1;
constexpr bool kDefaultAlwaysOnWifi = true;

void random_bytes(std::span<std::uint8_t> out) {
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
}

std::string make_uppercase_uuidv4() {
    std::array<std::uint8_t, 16> raw{};
    random_bytes(raw);
    raw[6] = static_cast<std::uint8_t>((raw[6] & 0x0fU) | 0x40U);
    raw[8] = static_cast<std::uint8_t>((raw[8] & 0x3fU) | 0x80U);

    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        out.push_back(kHex[(raw[i] >> 4U) & 0x0fU]);
        out.push_back(kHex[raw[i] & 0x0fU]);
    }
    return out;
}

bool is_valid_utf8_non_empty(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) {
        return false;
    }
    std::size_t i = 0;
    const std::size_t n = bytes.size();
    while (i < n) {
        const std::uint8_t b0 = bytes[i];
        if (b0 == 0x00) {
            return false;
        }
        if (b0 <= 0x7f) {
            ++i;
            continue;
        }
        if (b0 >= 0xc2 && b0 <= 0xdf) {
            if (i + 1 >= n) {
                return false;
            }
            const std::uint8_t b1 = bytes[i + 1];
            if (b1 < 0x80 || b1 > 0xbf) {
                return false;
            }
            i += 2;
            continue;
        }
        if (b0 >= 0xe0 && b0 <= 0xef) {
            if (i + 2 >= n) {
                return false;
            }
            const std::uint8_t b1 = bytes[i + 1];
            const std::uint8_t b2 = bytes[i + 2];
            if (b2 < 0x80 || b2 > 0xbf) {
                return false;
            }
            if ((b0 == 0xe0 && (b1 < 0xa0 || b1 > 0xbf)) ||
                (b0 == 0xed && (b1 < 0x80 || b1 > 0x9f)) ||
                (b0 != 0xe0 && b0 != 0xed && (b1 < 0x80 || b1 > 0xbf))) {
                return false;
            }
            i += 3;
            continue;
        }
        if (b0 >= 0xf0 && b0 <= 0xf4) {
            if (i + 3 >= n) {
                return false;
            }
            const std::uint8_t b1 = bytes[i + 1];
            const std::uint8_t b2 = bytes[i + 2];
            const std::uint8_t b3 = bytes[i + 3];
            if (b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf) {
                return false;
            }
            if ((b0 == 0xf0 && (b1 < 0x90 || b1 > 0xbf)) ||
                (b0 == 0xf4 && (b1 < 0x80 || b1 > 0x8f)) ||
                (b0 != 0xf0 && b0 != 0xf4 && (b1 < 0x80 || b1 > 0xbf))) {
                return false;
            }
            i += 4;
            continue;
        }
        return false;
    }
    return true;
}

bool is_valid_nrtlv_public_keys(std::span<const std::uint8_t> data) {
    return data.size() == RelayPairingMaterial::public_keys_payload_length &&
           data[0] == 1 && data[1] == 0 && data[2] == 32 &&
           data[35] == 2 && data[36] == 0 && data[37] == 32;
}

std::vector<std::uint8_t> string_bytes(std::string_view sv) {
    return std::vector<std::uint8_t>(sv.begin(), sv.end());
}

template <std::size_t N>
std::vector<std::uint8_t> array_bytes(const std::array<std::uint8_t, N>& arr) {
    return std::vector<std::uint8_t>(arr.begin(), arr.end());
}

}  // namespace

struct LocalPairingMaterial::State {
    std::unique_ptr<RelayPairingMaterial> relay;
    InnerAddresses addresses;
    std::string ids_device_id;
    std::optional<smp_p256::KeyPair> oob_key;
    std::array<std::uint8_t, AppleLeScOobData::value_length> oob_randomizer{};
    std::vector<std::uint8_t> oob_serialized;
    bool has_oob = false;

    ~State() {
        OPENSSL_cleanse(oob_randomizer.data(), oob_randomizer.size());
        if (!oob_serialized.empty()) {
            OPENSSL_cleanse(oob_serialized.data(), oob_serialized.size());
        }
    }
};

LocalPairingMaterial::LocalPairingMaterial(std::unique_ptr<State> state)
    : state_(std::move(state)) {}

LocalPairingMaterial::~LocalPairingMaterial() = default;

std::unique_ptr<LocalPairingMaterial> LocalPairingMaterial::generate() {
    auto state = std::make_unique<State>();
    state->relay = RelayPairingMaterial::generate();
    state->addresses = generate_inner_addresses([](std::span<std::uint8_t, 6> host) {
        random_bytes(host);
    });
    state->ids_device_id = make_uppercase_uuidv4();

    auto key = smp_p256::KeyPair::generate();
    random_bytes(state->oob_randomizer);
    auto pk = key.public_key();
    auto confirmation = smp_crypto::f4(
        std::span<const std::uint8_t, 32>(pk.data(), 32),
        std::span<const std::uint8_t, 32>(pk.data(), 32),
        state->oob_randomizer,
        0);
    OPENSSL_cleanse(pk.data(), pk.size());

    auto oob = AppleLeScOobData::make(state->oob_randomizer, confirmation);
    OPENSSL_cleanse(confirmation.data(), confirmation.size());
    state->oob_serialized = oob->serialize();
    state->oob_key = std::move(key);
    state->has_oob = true;

    return std::unique_ptr<LocalPairingMaterial>(new LocalPairingMaterial(std::move(state)));
}

std::vector<std::uint8_t> LocalPairingMaterial::notify_plaintext() const {
    if (!state_->has_oob) {
        throw std::logic_error("pairing-only OOB material is absent on restored LocalPairingMaterial");
    }

    const std::array<PairingNotify, 14> notifies = {{
        {kNotifyBluetoothOob, state_->oob_serialized},
        {kNotifyClassDKeys, state_->relay->class_d_public_keys()},
        {kNotifyClassCKeys, state_->relay->class_c_public_keys()},
        {kNotifyDeviceIdentity, state_->relay->identity_payload()},
        {kNotifyTerminusVersion,
         {static_cast<std::uint8_t>(kTerminusProtocolVersion >> 8U),
          static_cast<std::uint8_t>(kTerminusProtocolVersion & 0xffU)}},
        {kNotifyDeviceName, string_bytes(kDefaultDeviceName)},
        {kNotifyBuildVersion, string_bytes(kDefaultBuildVersion)},
        {kNotifyDeviceType, {kDefaultDeviceType}},
        {kNotifyAlwaysOnWifi, {static_cast<std::uint8_t>(kDefaultAlwaysOnWifi ? 1 : 0)}},
        {kNotifyIdsDeviceId, string_bytes(state_->ids_device_id)},
        {kNotifyInitiatorClassD, array_bytes(state_->addresses.initiator_class_d)},
        {kNotifyResponderClassD, array_bytes(state_->addresses.responder_class_d)},
        {kNotifyInitiatorClassC, array_bytes(state_->addresses.initiator_class_c)},
        {kNotifyResponderClassC, array_bytes(state_->addresses.responder_class_c)},
    }};
    return encode_notify_payloads(notifies);
}

std::vector<std::uint8_t> LocalPairingMaterial::bluetooth_oob_plaintext() const {
    if (!state_->has_oob) {
        throw std::logic_error("pairing-only OOB material is absent on restored LocalPairingMaterial");
    }
    const std::array<PairingNotify, 1> single = {{
        {kNotifyBluetoothOob, state_->oob_serialized},
    }};
    return encode_notify_payloads(single);
}

std::array<std::uint8_t, 16> LocalPairingMaterial::identity_uuid() const {
    return state_->relay->uuid();
}

std::array<std::uint8_t, 32> LocalPairingMaterial::identity_x25519_private() const {
    return state_->relay->identity_x25519_private();
}

std::array<std::uint8_t, 32> LocalPairingMaterial::class_d_ed25519_private() const {
    return state_->relay->class_d_ed25519_private();
}

std::array<std::uint8_t, 32> LocalPairingMaterial::class_c_ed25519_private() const {
    return state_->relay->class_c_ed25519_private();
}

std::vector<std::uint16_t> LocalPairingMaterial::notify_types() const {
    return {
        kNotifyBluetoothOob,
        kNotifyClassDKeys,
        kNotifyClassCKeys,
        kNotifyDeviceIdentity,
        kNotifyTerminusVersion,
        kNotifyDeviceName,
        kNotifyBuildVersion,
        kNotifyDeviceType,
        kNotifyAlwaysOnWifi,
        kNotifyIdsDeviceId,
        kNotifyInitiatorClassD,
        kNotifyResponderClassD,
        kNotifyInitiatorClassC,
        kNotifyResponderClassC,
    };
}

std::vector<std::size_t> LocalPairingMaterial::notify_lengths() const {
    return {
        AppleLeScOobData::serialized_length,
        RelayPairingMaterial::public_keys_payload_length,
        RelayPairingMaterial::public_keys_payload_length,
        RelayPairingMaterial::identity_payload_length,
        2,
        kDefaultDeviceName.size(),
        kDefaultBuildVersion.size(),
        1,
        1,
        state_->ids_device_id.size(),
        16,
        16,
        16,
        16,
    };
}

std::string LocalPairingMaterial::device_name_data() const {
    return std::string(kDefaultDeviceName);
}

std::string LocalPairingMaterial::build_version_data() const {
    return std::string(kDefaultBuildVersion);
}

std::uint8_t LocalPairingMaterial::device_type() const {
    return kDefaultDeviceType;
}

bool LocalPairingMaterial::always_on_wifi() const {
    return kDefaultAlwaysOnWifi;
}

std::string LocalPairingMaterial::ids_device_id_data() const {
    return state_->ids_device_id;
}

std::array<std::uint8_t, 16> LocalPairingMaterial::local_oob_randomizer() const {
    if (!state_->has_oob) {
        throw std::logic_error("pairing-only OOB material is absent on restored LocalPairingMaterial");
    }
    return state_->oob_randomizer;
}

smp_p256::KeyPair LocalPairingMaterial::take_oob_key() {
    if (!state_->oob_key.has_value()) {
        throw std::logic_error("SMP OOB key pair has already been taken or was not generated");
    }
    smp_p256::KeyPair key = std::move(*state_->oob_key);
    state_->oob_key.reset();
    return key;
}

LocalPairingMaterial::Snapshot LocalPairingMaterial::snapshot() const {
    return Snapshot{
        .relay = state_->relay->secrets(),
        .addresses = state_->addresses,
        .ids_device_id = state_->ids_device_id,
    };
}

std::unique_ptr<LocalPairingMaterial> LocalPairingMaterial::restore(Snapshot snapshot) {
    auto state = std::make_unique<State>();
    state->relay = RelayPairingMaterial::restore(snapshot.relay);
    state->addresses = snapshot.addresses;
    state->ids_device_id = std::move(snapshot.ids_device_id);
    state->has_oob = false;
    return std::unique_ptr<LocalPairingMaterial>(new LocalPairingMaterial(std::move(state)));
}

std::vector<std::uint8_t> encode_notify_payloads(std::span<const PairingNotify> notifies) {
    if (notifies.empty()) {
        throw std::invalid_argument("encode_notify_payloads requires at least one notify");
    }

    std::vector<IkePayload> chain;
    chain.reserve(notifies.size());
    for (const auto& notify : notifies) {
        if (notify.data.size() > kMaxNotifyDataSize) {
            throw std::invalid_argument("IKE notify data exceeds 65527 bytes");
        }
        IkePayload p;
        p.critical = false;
        p.payload_type = kIkeNotifyPayloadType;
        p.body.reserve(4 + notify.data.size());
        p.body.push_back(0x00);
        p.body.push_back(0x00);
        p.body.push_back(static_cast<std::uint8_t>((notify.type >> 8U) & 0xffU));
        p.body.push_back(static_cast<std::uint8_t>(notify.type & 0xffU));
        p.body.insert(p.body.end(), notify.data.begin(), notify.data.end());
        chain.push_back(std::move(p));
    }
    return encode_ike_payload_chain(chain);
}

std::vector<PairingNotify> decode_notify_payloads(std::uint8_t first_payload,
                                                  std::span<const std::uint8_t> plaintext) {
    if (first_payload != kIkeNotifyPayloadType || plaintext.empty()) {
        throw std::invalid_argument("invalid notify chain header or empty plaintext");
    }

    const std::vector<IkePayload> chain = parse_ike_payload_chain(first_payload, plaintext);
    if (chain.empty()) {
        throw std::invalid_argument("decoded empty IKE notify chain");
    }

    std::vector<PairingNotify> notifies;
    notifies.reserve(chain.size());
    for (const auto& payload : chain) {
        if (payload.payload_type != kIkeNotifyPayloadType || payload.critical ||
            payload.body.size() < 4 || payload.body[0] != 0x00 || payload.body[1] != 0x00) {
            throw std::invalid_argument("malformed IKE notify payload");
        }
        PairingNotify notify;
        notify.type = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(payload.body[2]) << 8U) |
            static_cast<std::uint16_t>(payload.body[3]));
        notify.data.assign(payload.body.begin() + 4, payload.body.end());
        notifies.push_back(std::move(notify));
    }
    return notifies;
}

DecodedPairingNotifies parse_peer_pairing_notifies(std::span<const PairingNotify> notifies) {
    if (notifies.empty()) {
        throw std::invalid_argument("peer pairing notifies must not be empty");
    }

    DecodedPairingNotifies out;
    out.summary.types.reserve(notifies.size());
    out.summary.lengths.reserve(notifies.size());

    std::set<std::uint16_t> seen_known;
    auto mark_known = [&](std::uint16_t type) {
        if (!seen_known.insert(type).second) {
            throw std::invalid_argument("duplicate known pairing notify type");
        }
    };

    for (const auto& notify : notifies) {
        out.summary.types.push_back(notify.type);
        out.summary.lengths.push_back(notify.data.size());

        switch (notify.type) {
        case kNotifyBluetoothOob: {
            mark_known(notify.type);
            if (notify.data.size() != AppleLeScOobData::serialized_length) {
                throw std::invalid_argument("invalid Bluetooth OOB notify length");
            }
            (void)AppleLeScOobData::parse(notify.data);
            out.bluetooth_oob = notify.data;
            break;
        }
        case kNotifyClassDKeys: {
            mark_known(notify.type);
            if (!is_valid_nrtlv_public_keys(notify.data)) {
                throw std::invalid_argument("invalid Class D keys NRTLV notify");
            }
            out.class_d_keys = notify.data;
            break;
        }
        case kNotifyClassCKeys: {
            mark_known(notify.type);
            if (!is_valid_nrtlv_public_keys(notify.data)) {
                throw std::invalid_argument("invalid Class C keys NRTLV notify");
            }
            out.class_c_keys = notify.data;
            break;
        }
        case kNotifyDeviceIdentity: {
            mark_known(notify.type);
            if (notify.data.size() != RelayPairingMaterial::identity_payload_length) {
                throw std::invalid_argument("invalid device identity notify length");
            }
            out.identity = notify.data;
            break;
        }
        case kNotifyTerminusVersion: {
            mark_known(notify.type);
            if (notify.data.size() < 2) {
                throw std::invalid_argument("Terminus version notify too short");
            }
            out.summary.protocol_version =
                (static_cast<int>(notify.data[0]) << 8) | static_cast<int>(notify.data[1]);
            break;
        }
        case kNotifyDeviceName: {
            mark_known(notify.type);
            if (!is_valid_utf8_non_empty(notify.data)) {
                throw std::invalid_argument("invalid UTF-8 device name notify");
            }
            out.summary.device_name.assign(
                reinterpret_cast<const char*>(notify.data.data()), notify.data.size());
            break;
        }
        case kNotifyBuildVersion: {
            mark_known(notify.type);
            if (!is_valid_utf8_non_empty(notify.data)) {
                throw std::invalid_argument("invalid UTF-8 build version notify");
            }
            out.summary.build_version.assign(
                reinterpret_cast<const char*>(notify.data.data()), notify.data.size());
            break;
        }
        case kNotifyDeviceType: {
            mark_known(notify.type);
            if (notify.data.size() != 1) {
                throw std::invalid_argument("invalid device type notify length");
            }
            out.summary.device_type = static_cast<int>(notify.data[0]);
            break;
        }
        case kNotifyAlwaysOnWifi: {
            mark_known(notify.type);
            if (notify.data.size() != 1) {
                throw std::invalid_argument("invalid always-on Wi-Fi notify length");
            }
            out.summary.always_on_wifi = (notify.data[0] != 0);
            break;
        }
        case kNotifyIdsDeviceId: {
            mark_known(notify.type);
            if (!is_valid_utf8_non_empty(notify.data)) {
                throw std::invalid_argument("invalid UTF-8 IDS device ID notify");
            }
            out.summary.has_ids_device_id = true;
            break;
        }
        default:
            break;
        }
    }

    static constexpr std::array<std::uint16_t, 9> kMandatoryTypes = {
        kNotifyBluetoothOob,
        kNotifyClassDKeys,
        kNotifyClassCKeys,
        kNotifyDeviceIdentity,
        kNotifyTerminusVersion,
        kNotifyDeviceName,
        kNotifyBuildVersion,
        kNotifyDeviceType,
        kNotifyAlwaysOnWifi,
    };
    for (const auto required : kMandatoryTypes) {
        if (!seen_known.contains(required)) {
            throw std::invalid_argument("missing mandatory peer pairing notify");
        }
    }

    return out;
}

}  // namespace aw
