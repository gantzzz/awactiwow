#include "aw/nw_service_connector.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <openssl/evp.h>

namespace aw {
namespace {

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept { EVP_PKEY_free(pkey); }
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* ctx) const noexcept { EVP_MD_CTX_free(ctx); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

void write_u16_be(std::uint8_t* dst, std::uint16_t value) noexcept {
    dst[0] = static_cast<std::uint8_t>((value >> 8) & 0xffu);
    dst[1] = static_cast<std::uint8_t>(value & 0xffu);
}

void write_u64_be(std::uint8_t* dst, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        dst[i] = static_cast<std::uint8_t>((value >> ((7 - i) * 8)) & 0xffu);
    }
}

[[nodiscard]] std::uint16_t read_u16_be(std::span<const std::uint8_t> src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) |
                                      static_cast<std::uint16_t>(src[1]));
}

[[nodiscard]] std::uint64_t read_u64_be(std::span<const std::uint8_t> src) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(src[i]);
    }
    return value;
}

[[nodiscard]] bool first_four_bytes_all_zero(std::span<const std::uint8_t, kNwscUuidLength> uuid) noexcept {
    return uuid[0] == 0 && uuid[1] == 0 && uuid[2] == 0 && uuid[3] == 0;
}

void validate_normal_start_fields(std::span<const std::uint8_t, kNwscUuidLength> uuid,
                                  std::string_view service_name) {
    if (first_four_bytes_all_zero(uuid)) {
        throw std::invalid_argument("NWSC NormalStart request_uuid[0..3] must not be all zero");
    }
    if (service_name.empty() || service_name.size() > kNwscMaxServiceLength) {
        throw std::invalid_argument("NWSC service_name length must be in 1..255");
    }
    if (service_name.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("NWSC service_name must not contain NUL bytes");
    }
}

void validate_operation_code(std::uint8_t operation) {
    if (operation != kNwscOperationNoOp && operation != kNwscOperationRetry) {
        throw std::invalid_argument("NWSC operation must be NoOp (0) or Retry (1)");
    }
}

void validate_feedback_flags(std::uint8_t flags) {
    if (flags != 0 && flags != kNwscFeedbackAccepted && flags != kNwscFeedbackRejectedByPolicy) {
        throw std::invalid_argument("NWSC feedback flags must be 0x00, 0x80, or 0x40");
    }
}

[[nodiscard]] std::vector<std::uint8_t> build_normal_start_frame_skeleton(
    std::uint16_t local_port,
    std::uint64_t sequence,
    std::span<const std::uint8_t, kNwscUuidLength> request_uuid,
    std::string_view service_name) {
    validate_normal_start_fields(request_uuid, service_name);

    const std::size_t service_len = service_name.size();
    const std::uint16_t body_len = static_cast<std::uint16_t>(kNwscNormalFixedBodyLength + service_len);
    std::vector<std::uint8_t> frame(kNwscLengthPrefixLength + body_len, 0);

    write_u16_be(frame.data(), body_len);
    write_u16_be(frame.data() + 2, local_port);
    write_u64_be(frame.data() + 4, sequence);
    std::copy(request_uuid.begin(), request_uuid.end(), frame.data() + 12);
    frame[28] = static_cast<std::uint8_t>(service_len);
    std::transform(service_name.begin(), service_name.end(), frame.data() + 29,
                   [](char ch) { return static_cast<std::uint8_t>(ch); });
    return frame;
}

[[nodiscard]] std::vector<std::uint8_t> build_operation_frame_skeleton(
    std::uint16_t local_port,
    std::uint64_t sequence,
    std::uint8_t operation) {
    validate_operation_code(operation);

    std::vector<std::uint8_t> frame(kNwscOperationFrameLength, 0);
    write_u16_be(frame.data(), static_cast<std::uint16_t>(kNwscOperationBodyLength));
    write_u16_be(frame.data() + 2, local_port);
    write_u64_be(frame.data() + 4, sequence);
    frame[80] = operation;
    return frame;
}

[[nodiscard]] std::array<std::uint8_t, kNwscSignatureLength> sign_ed25519(
    std::span<const std::uint8_t> transcript,
    std::span<const std::uint8_t, kNwscPrivateKeyLength> private_ed25519) {
    EvpPkeyPtr pkey(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, private_ed25519.data(), private_ed25519.size()));
    if (!pkey) {
        throw std::runtime_error("failed to import Ed25519 private key");
    }
    EvpMdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate EVP_MD_CTX");
    }
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        throw std::runtime_error("EVP_DigestSignInit failed for Ed25519");
    }

    std::array<std::uint8_t, kNwscSignatureLength> signature{};
    std::size_t sig_len = signature.size();
    if (EVP_DigestSign(ctx.get(), signature.data(), &sig_len, transcript.data(), transcript.size()) != 1 ||
        sig_len != signature.size()) {
        throw std::runtime_error("EVP_DigestSign failed for Ed25519");
    }
    return signature;
}

[[nodiscard]] bool verify_ed25519(
    std::span<const std::uint8_t> transcript,
    std::span<const std::uint8_t> signature,
    std::span<const std::uint8_t, kNwscPublicKeyLength> public_ed25519) {
    if (signature.size() != kNwscSignatureLength) {
        throw std::invalid_argument("NWSC signature must be 64 bytes");
    }
    EvpPkeyPtr pkey(EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, nullptr, public_ed25519.data(), public_ed25519.size()));
    if (!pkey) {
        return false;
    }
    EvpMdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate EVP_MD_CTX");
    }
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        return false;
    }
    return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                            transcript.data(), transcript.size()) == 1;
}

void append_hex_u16(std::string& out, std::uint16_t word) {
    static constexpr char kHexDigits[] = "0123456789abcdef";
    if (word == 0) {
        out.push_back('0');
        return;
    }
    bool started = false;
    for (int shift = 12; shift >= 0; shift -= 4) {
        const auto nibble = static_cast<unsigned>((word >> shift) & 0xfu);
        if (nibble != 0 || started) {
            out.push_back(kHexDigits[nibble]);
            started = true;
        }
    }
}

}  // namespace

std::vector<std::uint8_t> encode_nwsc_normal_start_request(
    std::uint16_t local_port,
    std::uint64_t sequence,
    std::span<const std::uint8_t, kNwscUuidLength> request_uuid,
    std::string_view service_name,
    std::span<const std::uint8_t, kNwscPrivateKeyLength> private_ed25519) {
    auto frame = build_normal_start_frame_skeleton(local_port, sequence, request_uuid, service_name);
    const auto sig = sign_ed25519(frame, private_ed25519);
    const std::size_t sig_offset = 29 + service_name.size();
    std::copy(sig.begin(), sig.end(), frame.data() + sig_offset);
    return frame;
}

std::vector<std::uint8_t> encode_nwsc_operation_request(
    std::uint16_t local_port,
    std::uint64_t sequence,
    std::uint8_t operation,
    std::span<const std::uint8_t, kNwscPrivateKeyLength> private_ed25519) {
    auto frame = build_operation_frame_skeleton(local_port, sequence, operation);
    const auto sig = sign_ed25519(frame, private_ed25519);
    std::copy(sig.begin(), sig.end(), frame.data() + 16);
    return frame;
}

std::vector<std::uint8_t> encode_nwsc_feedback(
    std::uint64_t reply_sequence,
    std::uint8_t flags,
    std::span<const std::uint8_t, kNwscPublicKeyLength> public_ed25519) {
    validate_feedback_flags(flags);

    std::vector<std::uint8_t> frame(kNwscFeedbackFrameLength, 0);
    write_u16_be(frame.data(), static_cast<std::uint16_t>(kNwscFeedbackBodyLength));
    frame[2] = flags;
    frame[3] = 0;
    write_u64_be(frame.data() + 4, reply_sequence);
    std::copy(public_ed25519.begin(), public_ed25519.end(), frame.data() + 12);
    return frame;
}

std::vector<std::uint8_t> nwsc_signing_transcript(const NwscMessage& message) {
    switch (message.kind) {
    case NwscMessage::Kind::NormalStart:
        return build_normal_start_frame_skeleton(
            message.normal.local_port, message.normal.sequence,
            message.normal.request_uuid, message.normal.service_name);
    case NwscMessage::Kind::Operation:
        return build_operation_frame_skeleton(
            message.operation.local_port, message.operation.sequence, message.operation.operation);
    case NwscMessage::Kind::Feedback:
        throw std::invalid_argument("NWSC feedback frames do not have a signing transcript");
    }
    throw std::invalid_argument("unknown NWSC message kind");
}

NwscMessage decode_nwsc_message(std::span<const std::uint8_t> frame) {
    if (frame.size() < kNwscLengthPrefixLength) {
        throw std::invalid_argument("NWSC frame shorter than 2-byte length prefix");
    }
    const std::uint16_t body_len = read_u16_be(frame.subspan(0, 2));
    if (static_cast<std::size_t>(body_len) != frame.size() - kNwscLengthPrefixLength) {
        throw std::invalid_argument("NWSC body_length does not match frame size");
    }

    if (body_len == kNwscFeedbackBodyLength) {
        const std::uint8_t flags = frame[2];
        validate_feedback_flags(flags);
        if (frame[3] != 0) {
            throw std::invalid_argument("NWSC feedback reserved byte must be zero");
        }
        NwscMessage msg;
        msg.kind = NwscMessage::Kind::Feedback;
        msg.feedback.flags = flags;
        msg.feedback.reply_sequence = read_u64_be(frame.subspan(4, 8));
        std::copy_n(frame.data() + 12, kNwscPublicKeyLength, msg.feedback.public_key.begin());
        return msg;
    }

    if (body_len == kNwscOperationBodyLength) {
        for (std::size_t i = 12; i < 16; ++i) {
            if (frame[i] != 0) {
                throw std::invalid_argument("NWSC operation discriminator must be all zero");
            }
        }
        const std::uint8_t op = frame[80];
        validate_operation_code(op);

        NwscMessage msg;
        msg.kind = NwscMessage::Kind::Operation;
        msg.operation.local_port = read_u16_be(frame.subspan(2, 2));
        msg.operation.sequence = read_u64_be(frame.subspan(4, 8));
        msg.operation.operation = op;
        msg.operation.signature.assign(frame.data() + 16, frame.data() + 16 + kNwscSignatureLength);
        return msg;
    }

    if (body_len > kNwscNormalFixedBodyLength &&
        body_len <= kNwscNormalFixedBodyLength + kNwscMaxServiceLength) {
        NwscMessage msg;
        msg.kind = NwscMessage::Kind::NormalStart;
        msg.normal.local_port = read_u16_be(frame.subspan(2, 2));
        msg.normal.sequence = read_u64_be(frame.subspan(4, 8));
        std::copy_n(frame.data() + 12, kNwscUuidLength, msg.normal.request_uuid.begin());

        const std::size_t service_len = frame[28];
        if (service_len == 0 || body_len != kNwscNormalFixedBodyLength + service_len) {
            throw std::invalid_argument("NWSC NormalStart service_len inconsistent with body_length");
        }
        msg.normal.service_name.assign(reinterpret_cast<const char*>(frame.data() + 29), service_len);
        validate_normal_start_fields(msg.normal.request_uuid, msg.normal.service_name);

        const std::size_t sig_offset = 29 + service_len;
        msg.normal.signature.assign(frame.data() + sig_offset,
                                    frame.data() + sig_offset + kNwscSignatureLength);
        return msg;
    }

    throw std::invalid_argument("unsupported NWSC body_length");
}

bool verify_nwsc_signature(const NwscMessage& message,
                           std::span<const std::uint8_t, kNwscPublicKeyLength> public_ed25519) {
    if (message.kind == NwscMessage::Kind::Feedback) {
        throw std::invalid_argument("NWSC feedback frames are not signed");
    }
    const auto& signature = (message.kind == NwscMessage::Kind::NormalStart)
                                ? message.normal.signature
                                : message.operation.signature;
    if (signature.size() != kNwscSignatureLength) {
        throw std::invalid_argument("NWSC signature must be 64 bytes");
    }
    const auto transcript = nwsc_signing_transcript(message);
    return verify_ed25519(transcript, signature, public_ed25519);
}

std::string nwsc_ipv6_endpoint(std::span<const std::uint8_t, 16> address, std::uint16_t port) {
    if (port == 0) {
        throw std::invalid_argument("NWSC IPv6 endpoint port must be non-zero");
    }
    std::array<std::uint16_t, 8> words{};
    for (std::size_t i = 0; i < 8; ++i) {
        words[i] = read_u16_be(address.subspan(i * 2, 2));
    }

    std::size_t best_start = 8;
    std::size_t best_len = 0;
    std::size_t cur_start = 0;
    std::size_t cur_len = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        if (words[i] == 0) {
            if (cur_len == 0) {
                cur_start = i;
            }
            ++cur_len;
            if (cur_len >= 2 && cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }

    std::string out;
    out.reserve(48);
    for (std::size_t i = 0; i < 8;) {
        if (best_len >= 2 && i == best_start) {
            out += "::";
            i += best_len;
            continue;
        }
        if (i > 0 && !(best_len >= 2 && i == best_start + best_len)) {
            out.push_back(':');
        }
        append_hex_u16(out, words[i]);
        ++i;
    }
    out.push_back('.');
    out += std::to_string(port);
    return out;
}

std::string nwsc_ipv4_endpoint(std::span<const std::uint8_t, 4> address, std::uint16_t port) {
    if (port == 0) {
        throw std::invalid_argument("NWSC IPv4 endpoint port must be non-zero");
    }
    std::string out;
    out.reserve(24);
    for (std::size_t i = 0; i < 4; ++i) {
        if (i > 0) {
            out.push_back('.');
        }
        out += std::to_string(address[i]);
    }
    out.push_back(':');
    out += std::to_string(port);
    return out;
}

std::uint64_t NwscSequenceAllocator::next() noexcept {
    const std::uint64_t current = next_;
    ++next_;
    if (next_ == 0) {
        next_ = 1;
    }
    return current;
}

std::uint64_t NwscSequenceAllocator::apple_initial_seed(std::int64_t wall_clock_millis,
                                                          std::int64_t elapsed_realtime_nanos) {
    if (elapsed_realtime_nanos < 0) {
        throw std::invalid_argument("elapsed_realtime_nanos must be non-negative");
    }
    const std::int64_t continuous_micros = elapsed_realtime_nanos / 1000;
    const std::int64_t boot_time_micros = wall_clock_millis * 1000 - continuous_micros;
    return static_cast<std::uint64_t>(boot_time_micros + (continuous_micros >> 1));
}

std::uint64_t nwsc_sequence_store_load(const std::string& path) {
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        throw std::runtime_error("failed to stat NWSC sequence store: " + ec.message());
    }
    if (!exists) {
        return 0;
    }

    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        throw std::runtime_error("failed to open NWSC sequence store for reading");
    }

    std::array<char, 33> buffer{};
    in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const std::size_t bytes_read = static_cast<std::size_t>(in.gcount());
    if (bytes_read == 0 || bytes_read > 32) {
        throw std::invalid_argument("NWSC sequence store content length must be in 1..32 bytes");
    }

    std::string_view text(buffer.data(), bytes_read);
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) {
        text.remove_suffix(1);
    }
    if (text.empty()) {
        throw std::invalid_argument("NWSC sequence store is empty after trimming");
    }
    for (char ch : text) {
        if (ch < '0' || ch > '9') {
            throw std::invalid_argument("NWSC sequence store contains non-digit characters");
        }
    }

    std::uint64_t value = 0;
    const auto [ptr, parse_ec] = std::from_chars(text.data(), text.data() + text.size(), value, 10);
    if (parse_ec != std::errc{} || ptr != text.data() + text.size()) {
        throw std::invalid_argument("NWSC sequence store value overflows uint64_t");
    }
    return value;
}

void nwsc_sequence_store_save(const std::string& path, std::uint64_t next_sequence) {
    const std::filesystem::path target_path(path);
    const std::filesystem::path tmp_path(path + ".tmp");

    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            throw std::runtime_error("failed to open temporary NWSC sequence store for writing");
        }
        out << next_sequence << '\n';
        out.flush();
        if (!out.good()) {
            throw std::runtime_error("failed to write NWSC sequence store");
        }
    }

    std::error_code ec;
    std::filesystem::rename(tmp_path, target_path, ec);
    if (ec) {
        throw std::runtime_error("failed to rename NWSC sequence store: " + ec.message());
    }
}

std::uint64_t nwsc_sequence_reserve_after(std::uint64_t sequence) {
    if (sequence > std::numeric_limits<std::uint64_t>::max() - kNwscSequenceReservationSize) {
        throw std::invalid_argument("NWSC sequence reservation overflows uint64_t");
    }
    return sequence + kNwscSequenceReservationSize;
}

std::uint64_t nwsc_sequence_choose_seed(std::uint64_t clock_seed, std::uint64_t persisted) {
    if (persisted != 0) {
        return nwsc_sequence_reserve_after(std::max(clock_seed, persisted));
    }
    return clock_seed == 0 ? 1 : clock_seed;
}

}  // namespace aw
