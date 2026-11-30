#include "aw/ike_fragments.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

void cleanse_vector(std::vector<std::uint8_t>& buf) noexcept {
    if (!buf.empty()) {
        OPENSSL_cleanse(buf.data(), buf.size());
    }
}

}  // namespace

IkeFragmentAssembler::~IkeFragmentAssembler() {
    reset();
}

void IkeFragmentAssembler::reset() noexcept {
    for (auto& slot : parts_) {
        if (slot.has_value()) {
            cleanse_vector(*slot);
            slot.reset();
        }
    }
    parts_.clear();
    first_payload_ = 0;
    total_size_ = 0;
    poisoned_ = false;
}

std::optional<IkeReassembled> IkeFragmentAssembler::push(
    std::uint16_t number,
    std::uint16_t count,
    std::uint8_t first_payload,
    std::span<const std::uint8_t> authenticated_plaintext) {
    if (poisoned_) {
        throw std::logic_error("IkeFragmentAssembler is poisoned");
    }

    try {
        if (authenticated_plaintext.size() > kMaxPlaintext) {
            throw std::invalid_argument("Authenticated fragment plaintext exceeds maximum size");
        }

        if (number == 0 && count == 0) {
            if (!parts_.empty()) {
                throw std::invalid_argument("Unfragmented packet received during active assembly");
            }
            IkeReassembled out;
            out.first_payload = first_payload;
            out.plaintext.assign(authenticated_plaintext.begin(), authenticated_plaintext.end());
            return out;
        }

        if (count < 1 || count > kMaxFragments) {
            throw std::invalid_argument("Invalid IKE fragment total count");
        }
        if (number < 1 || number > count) {
            throw std::invalid_argument("Invalid IKE fragment number");
        }
        const bool valid_first_payload =
            (number == 1 && first_payload != 0) || (number != 1 && first_payload == 0);
        if (!valid_first_payload) {
            throw std::invalid_argument("Invalid first_payload for IKE fragment number");
        }

        if (parts_.empty()) {
            parts_.resize(count);
        } else if (parts_.size() != count) {
            throw std::invalid_argument("IKE fragment total count mismatch");
        }

        auto& slot = parts_[number - 1];
        if (slot.has_value()) {
            const bool same_bytes =
                slot->size() == authenticated_plaintext.size() &&
                std::equal(slot->begin(), slot->end(), authenticated_plaintext.begin());
            const bool same_first_payload = (number != 1) || (first_payload == first_payload_);
            if (!same_bytes || !same_first_payload) {
                throw std::invalid_argument("Conflicting duplicate IKE fragment");
            }
            return std::nullopt;
        }

        if (total_size_ > kMaxPlaintext - authenticated_plaintext.size()) {
            throw std::invalid_argument("Reassembled IKE plaintext exceeds maximum size");
        }

        slot.emplace(authenticated_plaintext.begin(), authenticated_plaintext.end());
        total_size_ += authenticated_plaintext.size();
        if (number == 1) {
            first_payload_ = first_payload;
        }

        for (const auto& part : parts_) {
            if (!part.has_value()) {
                return std::nullopt;
            }
        }

        std::vector<std::uint8_t> combined;
        combined.reserve(total_size_);
        for (const auto& part : parts_) {
            combined.insert(combined.end(), part->begin(), part->end());
        }
        const std::uint8_t assembled_first_payload = first_payload_;
        reset();
        return IkeReassembled{assembled_first_payload, std::move(combined)};
    } catch (...) {
        reset();
        poisoned_ = true;
        throw;
    }
}

}  // namespace aw
