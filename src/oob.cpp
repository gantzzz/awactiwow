#include "aw/oob.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {

AppleLeScOobData::AppleLeScOobData(
    std::span<const std::uint8_t, value_length> randomizer,
    std::span<const std::uint8_t, value_length> confirmation) {
    std::copy(randomizer.begin(), randomizer.end(), randomizer_.begin());
    std::copy(confirmation.begin(), confirmation.end(), confirmation_.begin());
}

AppleLeScOobData::~AppleLeScOobData() {
    destroy();
}

std::unique_ptr<AppleLeScOobData> AppleLeScOobData::make(
    std::span<const std::uint8_t, value_length> randomizer,
    std::span<const std::uint8_t, value_length> confirmation) {
    return std::unique_ptr<AppleLeScOobData>(new AppleLeScOobData(randomizer, confirmation));
}

std::unique_ptr<AppleLeScOobData> AppleLeScOobData::parse(
    std::span<const std::uint8_t> serialized) {
    if (serialized.size() != serialized_length) {
        throw std::invalid_argument("Apple LE SC OOB record must be exactly 34 bytes");
    }

    const std::uint8_t first_tag = serialized[0];
    const std::uint8_t second_tag = serialized[1U + value_length];
    const auto first_val = serialized.subspan<1U, value_length>();
    const auto second_val = serialized.subspan<2U + value_length, value_length>();

    if (first_tag == randomizer_tag && second_tag == confirmation_tag) {
        return make(first_val, second_val);
    }
    if (first_tag == confirmation_tag && second_tag == randomizer_tag) {
        return make(second_val, first_val);
    }

    throw std::invalid_argument("Invalid or duplicate tags in Apple LE SC OOB record");
}

std::vector<std::uint8_t> AppleLeScOobData::serialize() const {
    const Value& r = randomizer_ref();
    const Value& c = confirmation_ref();

    std::vector<std::uint8_t> out;
    out.reserve(serialized_length);
    out.push_back(randomizer_tag);
    out.insert(out.end(), r.begin(), r.end());
    out.push_back(confirmation_tag);
    out.insert(out.end(), c.begin(), c.end());
    return out;
}

std::vector<std::uint8_t> AppleLeScOobData::randomizer_for_android() const {
    const Value& r = randomizer_ref();
    return std::vector<std::uint8_t>(r.begin(), r.end());
}

std::vector<std::uint8_t> AppleLeScOobData::confirmation_for_android() const {
    const Value& c = confirmation_ref();
    return std::vector<std::uint8_t>(c.begin(), c.end());
}

void AppleLeScOobData::destroy() {
    wipe(randomizer_);
    wipe(confirmation_);
    destroyed_ = true;
}

bool AppleLeScOobData::destroyed() const noexcept {
    return destroyed_;
}

const AppleLeScOobData::Value& AppleLeScOobData::randomizer_ref() const {
    if (destroyed_) {
        throw std::logic_error("AppleLeScOobData has been destroyed");
    }
    return randomizer_;
}

const AppleLeScOobData::Value& AppleLeScOobData::confirmation_ref() const {
    if (destroyed_) {
        throw std::logic_error("AppleLeScOobData has been destroyed");
    }
    return confirmation_;
}

void AppleLeScOobData::wipe(Value& value) noexcept {
    volatile std::uint8_t* ptr = value.data();
    for (std::size_t i = 0U; i < value.size(); ++i) {
        ptr[i] = 0U;
    }
}

}  // namespace aw
