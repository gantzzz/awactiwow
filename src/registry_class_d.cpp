#include "aw/registry_class_d.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxPayload = 1048576;

void validate_mode(RegistryPairingMode mode) {
    const int raw = static_cast<int>(mode);
    if (raw < 0 || raw > 5) {
        throw std::invalid_argument("RegistryPairingMode out of range 0..5");
    }
}

void append_varint(std::vector<std::uint8_t>& out, std::uint64_t value) {
    while (value >= 0x80U) {
        out.push_back(static_cast<std::uint8_t>((value & 0x7fU) | 0x80U));
        value >>= 7U;
    }
    out.push_back(static_cast<std::uint8_t>(value));
}

void append_int32_field(std::vector<std::uint8_t>& out, std::uint32_t field_number, int value) {
    if (value < 0) {
        throw std::invalid_argument("RegistryClassD varint must be non-negative");
    }
    append_varint(out, static_cast<std::uint64_t>(field_number) << 3U);
    append_varint(out, static_cast<std::uint64_t>(value));
}

class PbReader {
public:
    explicit PbReader(std::span<const std::uint8_t> data) : data_(data) {}

    [[nodiscard]] bool eof() const noexcept { return pos_ == data_.size(); }

    [[nodiscard]] std::uint64_t read_varint() {
        std::uint64_t result = 0;
        for (unsigned i = 0; i < 10; ++i) {
            if (pos_ >= data_.size()) {
                throw std::invalid_argument("truncated protobuf varint");
            }
            const std::uint8_t byte = data_[pos_++];
            if (i == 9 && (byte & 0xfeU) != 0) {
                throw std::invalid_argument("overflow in protobuf varint");
            }
            result |= static_cast<std::uint64_t>(byte & 0x7fU) << (7U * i);
            if ((byte & 0x80U) == 0) {
                return result;
            }
        }
        throw std::invalid_argument("overlong protobuf varint");
    }

    [[nodiscard]] int read_bounded_int32_varint() {
        std::uint64_t result = 0;
        for (unsigned i = 0; i < 5; ++i) {
            if (pos_ >= data_.size()) {
                throw std::invalid_argument("truncated protobuf int32 varint");
            }
            const std::uint8_t byte = data_[pos_++];
            if (i == 4 && (byte & 0xf8U) != 0) {
                throw std::invalid_argument("RegistryClassD varint exceeds INT32_MAX");
            }
            result |= static_cast<std::uint64_t>(byte & 0x7fU) << (7U * i);
            if ((byte & 0x80U) == 0) {
                if (result > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
                    throw std::invalid_argument("RegistryClassD varint exceeds INT32_MAX");
                }
                return static_cast<int>(result);
            }
        }
        throw std::invalid_argument("RegistryClassD varint exceeds 5 bytes");
    }

    struct Tag {
        std::uint32_t field = 0;
        std::uint8_t wire = 0;
    };

    [[nodiscard]] Tag read_tag() {
        const std::uint64_t raw = read_varint();
        if (raw > std::numeric_limits<std::uint32_t>::max()) {
            throw std::invalid_argument("protobuf tag exceeds uint32");
        }
        const auto tag32 = static_cast<std::uint32_t>(raw);
        const std::uint32_t field = tag32 >> 3U;
        const auto wire = static_cast<std::uint8_t>(tag32 & 0x07U);
        if (field == 0 || (wire != 0 && wire != 1 && wire != 2 && wire != 5)) {
            throw std::invalid_argument("invalid protobuf tag or wire type");
        }
        return Tag{field, wire};
    }

    void skip_field(std::uint8_t wire) {
        switch (wire) {
        case 0:
            (void)read_varint();
            break;
        case 1:
            if (data_.size() - pos_ < 8) {
                throw std::invalid_argument("truncated protobuf fixed64");
            }
            pos_ += 8;
            break;
        case 2: {
            const std::uint64_t len = read_varint();
            if (len > data_.size() - pos_) {
                throw std::invalid_argument("truncated protobuf length-delimited field");
            }
            pos_ += static_cast<std::size_t>(len);
            break;
        }
        case 5:
            if (data_.size() - pos_ < 4) {
                throw std::invalid_argument("truncated protobuf fixed32");
            }
            pos_ += 4;
            break;
        default:
            throw std::invalid_argument("unsupported protobuf wire type");
        }
    }

private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

}  // namespace

PairingModeRequest pairing_mode_ios26_6(RegistryPairingMode mode) {
    validate_mode(mode);
    return PairingModeRequest{
        .mode = mode,
        .phone_protocol_max = kRegistryPhoneProtocolMax,
        .watch_protocol = kRegistryWatchProtocol,
        .phone_protocol_min = kRegistryPhoneProtocolMin,
    };
}

PairingModeRequest pairing_mode_runtime(RegistryPairingMode mode, int watch_pairing_version) {
    validate_mode(mode);
    if (watch_pairing_version < kRegistryPhoneProtocolMin ||
        watch_pairing_version > kRegistryPhoneProtocolMax) {
        throw std::invalid_argument("watch_pairing_version must be in 25..26");
    }
    return PairingModeRequest{
        .mode = mode,
        .phone_protocol_max = kRegistryPhoneProtocolMax,
        .watch_protocol = watch_pairing_version,
        .phone_protocol_min = kRegistryPhoneProtocolMin,
    };
}

std::vector<std::uint8_t> encode_pairing_mode_request(const PairingModeRequest& request) {
    validate_mode(request.mode);
    std::vector<std::uint8_t> out;
    append_int32_field(out, 1, static_cast<int>(request.mode));
    if (request.phone_protocol_max.has_value()) {
        append_int32_field(out, 2, *request.phone_protocol_max);
    }
    if (request.watch_protocol.has_value()) {
        append_int32_field(out, 3, *request.watch_protocol);
    }
    if (request.phone_protocol_min.has_value()) {
        append_int32_field(out, 4, *request.phone_protocol_min);
    }
    if (out.size() > kMaxPayload) {
        throw std::invalid_argument("encoded PairingModeRequest exceeds 1 MiB limit");
    }
    return out;
}

PairingModeRequest decode_pairing_mode_request(std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxPayload) {
        throw std::invalid_argument("PairingModeRequest payload exceeds 1 MiB limit");
    }

    PairingModeRequest req;
    bool has_mode = false;
    PbReader reader(payload);

    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            if (has_mode || tag.wire != 0) {
                throw std::invalid_argument("invalid or duplicate mode field in PairingModeRequest");
            }
            const int raw = reader.read_bounded_int32_varint();
            if (raw < 0 || raw > 5) {
                throw std::invalid_argument("PairingModeRequest mode out of range 0..5");
            }
            req.mode = static_cast<RegistryPairingMode>(raw);
            has_mode = true;
        } else if (tag.field == 2) {
            if (req.phone_protocol_max.has_value() || tag.wire != 0) {
                throw std::invalid_argument("invalid or duplicate phone_protocol_max");
            }
            req.phone_protocol_max = reader.read_bounded_int32_varint();
        } else if (tag.field == 3) {
            if (req.watch_protocol.has_value() || tag.wire != 0) {
                throw std::invalid_argument("invalid or duplicate watch_protocol");
            }
            req.watch_protocol = reader.read_bounded_int32_varint();
        } else if (tag.field == 4) {
            if (req.phone_protocol_min.has_value() || tag.wire != 0) {
                throw std::invalid_argument("invalid or duplicate phone_protocol_min");
            }
            req.phone_protocol_min = reader.read_bounded_int32_varint();
        } else {
            reader.skip_field(tag.wire);
        }
    }
    if (!has_mode) {
        throw std::invalid_argument("missing required mode field in PairingModeRequest");
    }
    return req;
}

std::vector<std::uint8_t> encode_pairing_mode_response(PairingModeResponse response) {
    std::vector<std::uint8_t> out;
    append_int32_field(out, 1, response.success ? 1 : 0);
    return out;
}

PairingModeResponse decode_pairing_mode_response(std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxPayload) {
        throw std::invalid_argument("PairingModeResponse payload exceeds 1 MiB limit");
    }

    PairingModeResponse resp;
    bool has_success = false;
    PbReader reader(payload);

    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            if (has_success || tag.wire != 0) {
                throw std::invalid_argument("invalid or duplicate success field in PairingModeResponse");
            }
            const int val = reader.read_bounded_int32_varint();
            if (val > 1) {
                throw std::invalid_argument("PairingModeResponse success boolean out of range");
            }
            resp.success = (val == 1);
            has_success = true;
        } else {
            reader.skip_field(tag.wire);
        }
    }
    if (!has_success) {
        throw std::invalid_argument("missing required success field in PairingModeResponse");
    }
    return resp;
}

}  // namespace aw
