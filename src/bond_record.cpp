#include "aw/bond_record.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace aw {
namespace {

constexpr std::array<std::uint8_t, 4> kBondRecordMagic = {'A', 'W', 'B', '1'};
constexpr std::uint8_t kBondRecordVersion = 0x01;
constexpr std::uint8_t kMinEncryptionKeySize = 7;
constexpr std::uint8_t kMaxEncryptionKeySize = 16;

void validate_record(const BondRecord& record) {
    if (record.local_address_type > 1U || record.peer_connection_address_type > 1U ||
        record.peer_identity_address_type > 1U) {
        throw std::invalid_argument("bond_record: address type must be 0 or 1");
    }
    if (record.encryption_key_size < kMinEncryptionKeySize ||
        record.encryption_key_size > kMaxEncryptionKeySize) {
        throw std::invalid_argument("bond_record: encryption key size must be in 7..16");
    }
}

template <std::size_t N>
void append_array(std::vector<std::uint8_t>& out, const std::array<std::uint8_t, N>& src) {
    out.insert(out.end(), src.begin(), src.end());
}

template <std::size_t N>
void copy_array(std::span<const std::uint8_t> src, std::size_t offset, std::array<std::uint8_t, N>& dst) {
    std::copy_n(src.begin() + static_cast<std::ptrdiff_t>(offset), N, dst.begin());
}

}  // namespace

std::vector<std::uint8_t> BondRecord::encode() const {
    validate_record(*this);

    std::vector<std::uint8_t> out;
    out.reserve(serialized_length);
    append_array(out, kBondRecordMagic);
    out.push_back(kBondRecordVersion);
    out.push_back(local_address_type);
    append_array(out, local_address);
    out.push_back(peer_connection_address_type);
    append_array(out, peer_connection_address);
    out.push_back(peer_identity_address_type);
    append_array(out, peer_identity_address);
    append_array(out, long_term_key);
    append_array(out, local_identity_resolving_key);
    append_array(out, peer_identity_resolving_key);
    out.push_back(encryption_key_size);
    return out;
}

BondRecord BondRecord::decode(std::span<const std::uint8_t> serialized) {
    if (serialized.size() != serialized_length) {
        throw std::invalid_argument("bond_record: invalid serialized length");
    }
    if (!std::equal(kBondRecordMagic.begin(), kBondRecordMagic.end(), serialized.begin())) {
        throw std::invalid_argument("bond_record: invalid magic");
    }
    if (serialized[4] != kBondRecordVersion) {
        throw std::invalid_argument("bond_record: unsupported version");
    }

    BondRecord record;
    record.local_address_type = serialized[5];
    copy_array(serialized, 6, record.local_address);
    record.peer_connection_address_type = serialized[12];
    copy_array(serialized, 13, record.peer_connection_address);
    record.peer_identity_address_type = serialized[19];
    copy_array(serialized, 20, record.peer_identity_address);
    copy_array(serialized, 26, record.long_term_key);
    copy_array(serialized, 42, record.local_identity_resolving_key);
    copy_array(serialized, 58, record.peer_identity_resolving_key);
    record.encryption_key_size = serialized[74];

    validate_record(record);
    return record;
}

std::string BondRecord::peer_identity_address_text(std::span<const std::uint8_t> serialized) {
    static constexpr std::array<char, 16> kUpperHex = {
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};

    const BondRecord record = decode(serialized);
    std::string text;
    text.reserve(17);
    for (std::size_t i = 0; i < record.peer_identity_address.size(); ++i) {
        if (i > 0) {
            text.push_back(':');
        }
        const std::uint8_t byte = record.peer_identity_address[record.peer_identity_address.size() - 1U - i];
        text.push_back(kUpperHex[(byte >> 4U) & 0x0FU]);
        text.push_back(kUpperHex[byte & 0x0FU]);
    }
    return text;
}

}  // namespace aw
