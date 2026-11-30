#include "aw/pairing_record.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "aw/crypto.hpp"

namespace aw {
namespace {

constexpr std::array<std::uint8_t, 5> kSealedPairingHeader = {'A', 'W', 'P', '1', 0x01};
constexpr std::size_t kMinSealedPairingLength =
    kSealedPairingHeader.size() + kAesGcmNonceLength + kAesGcmTagLength;  // 33 bytes
constexpr std::size_t kMaxVariableFieldLength = 65'535;
constexpr std::size_t kMaxPairingFileReadBytes = 1'048'576;

class CleanseGuard {
public:
    explicit CleanseGuard(std::vector<std::uint8_t>& buf) : buf_(buf) {}
    ~CleanseGuard() {
        if (!buf_.empty()) {
            OPENSSL_cleanse(buf_.data(), buf_.size());
        }
    }
    CleanseGuard(const CleanseGuard&) = delete;
    CleanseGuard& operator=(const CleanseGuard&) = delete;

private:
    std::vector<std::uint8_t>& buf_;
};

class UniqueFd {
public:
    UniqueFd() = default;
    explicit UniqueFd(int fd) : fd_(fd) {}
    ~UniqueFd() { close_quietly(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    [[nodiscard]] int get() const { return fd_; }

    int close_checked() {
        if (fd_ < 0) {
            return 0;
        }
        const int fd = fd_;
        fd_ = -1;
        return ::close(fd);
    }

    void close_quietly() {
        if (fd_ >= 0) {
            const int fd = fd_;
            fd_ = -1;
            ::close(fd);
        }
    }

private:
    int fd_ = -1;
};

[[nodiscard]] std::runtime_error make_errno_error(const std::string& context, int err) {
    return std::runtime_error(context + ": " + std::strerror(err));
}

void write_file_atomic(const std::string& path, std::span<const std::uint8_t> data) {
    const std::string tmp_path = path + ".tmp";
    int raw_fd = -1;
    do {
        raw_fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    } while (raw_fd < 0 && errno == EINTR);

    if (raw_fd < 0) {
        throw make_errno_error("failed to open temporary file " + tmp_path, errno);
    }

    try {
        UniqueFd fd(raw_fd);
        std::size_t written = 0;
        while (written < data.size()) {
            const ssize_t n = ::write(fd.get(), data.data() + written, data.size() - written);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throw make_errno_error("failed to write " + tmp_path, errno);
            }
            written += static_cast<std::size_t>(n);
        }

        while (::fsync(fd.get()) < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw make_errno_error("failed to fsync " + tmp_path, errno);
        }

        if (fd.close_checked() < 0) {
            throw make_errno_error("failed to close " + tmp_path, errno);
        }

        if (::rename(tmp_path.c_str(), path.c_str()) < 0) {
            throw make_errno_error("failed to rename " + tmp_path + " to " + path, errno);
        }
    } catch (...) {
        ::unlink(tmp_path.c_str());
        throw;
    }
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> read_file_bounded(const std::string& path,
                                                                        std::size_t max_bytes) {
    int raw_fd = -1;
    do {
        raw_fd = ::open(path.c_str(), O_RDONLY);
    } while (raw_fd < 0 && errno == EINTR);

    if (raw_fd < 0) {
        if (errno == ENOENT) {
            return std::nullopt;
        }
        throw make_errno_error("failed to open " + path, errno);
    }

    UniqueFd fd(raw_fd);
    std::vector<std::uint8_t> contents;
    std::array<std::uint8_t, 4096> chunk{};

    while (true) {
        const ssize_t n = ::read(fd.get(), chunk.data(), chunk.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw make_errno_error("failed to read " + path, errno);
        }
        if (n == 0) {
            break;
        }
        const auto count = static_cast<std::size_t>(n);
        if (contents.size() + count > max_bytes) {
            throw std::runtime_error("pairing record file exceeds maximum allowed size: " + path);
        }
        contents.insert(contents.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(count));
    }

    return contents;
}

template <std::size_t N>
void append_fixed(std::vector<std::uint8_t>& out, const std::array<std::uint8_t, N>& arr) {
    out.insert(out.end(), arr.begin(), arr.end());
}

void append_length_prefixed(std::vector<std::uint8_t>& out, std::span<const std::uint8_t> data,
                            std::string_view field_name) {
    if (data.size() > kMaxVariableFieldLength) {
        throw std::invalid_argument(std::string(field_name) + ": exceeds 65535 bytes");
    }
    const auto len = static_cast<std::uint16_t>(data.size());
    out.push_back(static_cast<std::uint8_t>((len >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(len & 0xFFU));
    out.insert(out.end(), data.begin(), data.end());
}

[[nodiscard]] std::vector<std::uint8_t> serialize_plaintext(const PairingRecord& record) {
    if (record.material.ids_device_id.size() > kMaxVariableFieldLength ||
        record.peer_class_d_keys.size() > kMaxVariableFieldLength ||
        record.peer_class_c_keys.size() > kMaxVariableFieldLength ||
        record.peer_identity.size() > kMaxVariableFieldLength) {
        throw std::invalid_argument("pairing_record: variable field exceeds 65535 bytes");
    }

    const std::size_t total_size =
        240U + 8U + record.material.ids_device_id.size() + record.peer_class_d_keys.size() +
        record.peer_class_c_keys.size() + record.peer_identity.size();

    std::vector<std::uint8_t> out;
    out.reserve(total_size);

    append_fixed(out, record.material.relay.uuid);
    append_fixed(out, record.material.relay.identity_x25519_private);
    append_fixed(out, record.material.relay.class_d_ed25519_private);
    append_fixed(out, record.material.relay.class_d_x25519_private);
    append_fixed(out, record.material.relay.class_c_ed25519_private);
    append_fixed(out, record.material.relay.class_c_x25519_private);
    append_fixed(out, record.material.addresses.initiator_class_d);
    append_fixed(out, record.material.addresses.responder_class_d);
    append_fixed(out, record.material.addresses.initiator_class_c);
    append_fixed(out, record.material.addresses.responder_class_c);

    const std::span<const std::uint8_t> ids_bytes(
        reinterpret_cast<const std::uint8_t*>(record.material.ids_device_id.data()),
        record.material.ids_device_id.size());
    append_length_prefixed(out, ids_bytes, "ids_device_id");
    append_length_prefixed(out, record.peer_class_d_keys, "peer_class_d_keys");
    append_length_prefixed(out, record.peer_class_c_keys, "peer_class_c_keys");
    append_length_prefixed(out, record.peer_identity, "peer_identity");

    return out;
}

template <std::size_t N>
void read_fixed(std::span<const std::uint8_t> src, std::size_t& offset, std::array<std::uint8_t, N>& dst) {
    if (src.size() - offset < N) {
        throw std::runtime_error("pairing_record: truncated plaintext");
    }
    std::copy_n(src.begin() + static_cast<std::ptrdiff_t>(offset), N, dst.begin());
    offset += N;
}

[[nodiscard]] std::span<const std::uint8_t> read_length_prefixed(std::span<const std::uint8_t> src,
                                                                 std::size_t& offset) {
    if (src.size() - offset < 2U) {
        throw std::runtime_error("pairing_record: truncated length prefix");
    }
    const std::size_t len = (static_cast<std::size_t>(src[offset]) << 8U) |
                            static_cast<std::size_t>(src[offset + 1U]);
    offset += 2U;
    if (src.size() - offset < len) {
        throw std::runtime_error("pairing_record: truncated variable field");
    }
    const auto field = src.subspan(offset, len);
    offset += len;
    return field;
}

[[nodiscard]] PairingRecord parse_plaintext(std::span<const std::uint8_t> plaintext) {
    PairingRecord record;
    std::size_t offset = 0;

    read_fixed(plaintext, offset, record.material.relay.uuid);
    read_fixed(plaintext, offset, record.material.relay.identity_x25519_private);
    read_fixed(plaintext, offset, record.material.relay.class_d_ed25519_private);
    read_fixed(plaintext, offset, record.material.relay.class_d_x25519_private);
    read_fixed(plaintext, offset, record.material.relay.class_c_ed25519_private);
    read_fixed(plaintext, offset, record.material.relay.class_c_x25519_private);
    read_fixed(plaintext, offset, record.material.addresses.initiator_class_d);
    read_fixed(plaintext, offset, record.material.addresses.responder_class_d);
    read_fixed(plaintext, offset, record.material.addresses.initiator_class_c);
    read_fixed(plaintext, offset, record.material.addresses.responder_class_c);

    const auto ids_span = read_length_prefixed(plaintext, offset);
    record.material.ids_device_id.assign(
        reinterpret_cast<const char*>(ids_span.data()), ids_span.size());

    const auto d_keys_span = read_length_prefixed(plaintext, offset);
    record.peer_class_d_keys.assign(d_keys_span.begin(), d_keys_span.end());

    const auto c_keys_span = read_length_prefixed(plaintext, offset);
    record.peer_class_c_keys.assign(c_keys_span.begin(), c_keys_span.end());

    const auto identity_span = read_length_prefixed(plaintext, offset);
    record.peer_identity.assign(identity_span.begin(), identity_span.end());

    if (offset != plaintext.size()) {
        throw std::runtime_error("pairing_record: unexpected trailing bytes in plaintext");
    }

    return record;
}

}  // namespace

void save_pairing_record(const std::string& path, const BondStoreKey& key, const PairingRecord& record) {
    std::vector<std::uint8_t> plaintext = serialize_plaintext(record);
    CleanseGuard guard(plaintext);

    std::array<std::uint8_t, kAesGcmNonceLength> nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        throw std::runtime_error("failed to generate AES-GCM nonce for pairing record");
    }

    const Aes256GcmCiphertext sealed =
        encrypt_aes_256_gcm(key.bytes, nonce, plaintext, kSealedPairingHeader);
    OPENSSL_cleanse(plaintext.data(), plaintext.size());

    std::vector<std::uint8_t> wire;
    wire.reserve(kMinSealedPairingLength + sealed.ciphertext.size());
    wire.insert(wire.end(), kSealedPairingHeader.begin(), kSealedPairingHeader.end());
    wire.insert(wire.end(), nonce.begin(), nonce.end());
    wire.insert(wire.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
    wire.insert(wire.end(), sealed.tag.begin(), sealed.tag.end());

    write_file_atomic(path, wire);
}

std::optional<PairingRecord> load_pairing_record(const std::string& path, const BondStoreKey& key) {
    auto file_bytes = read_file_bounded(path, kMaxPairingFileReadBytes);
    if (!file_bytes.has_value()) {
        return std::nullopt;
    }

    const std::span<const std::uint8_t> data(*file_bytes);
    if (data.size() < kMinSealedPairingLength) {
        throw std::runtime_error("sealed pairing record file is truncated");
    }
    if (!std::equal(kSealedPairingHeader.begin(), kSealedPairingHeader.end(), data.begin())) {
        throw std::runtime_error("sealed pairing record file has invalid magic or version");
    }

    const auto aad = data.subspan(0, kSealedPairingHeader.size());
    const auto nonce_span = data.subspan(kSealedPairingHeader.size(), kAesGcmNonceLength);
    const std::size_t ct_offset = kSealedPairingHeader.size() + kAesGcmNonceLength;
    const std::size_t ct_len = data.size() - kMinSealedPairingLength;
    const auto ciphertext = data.subspan(ct_offset, ct_len);
    const auto tag_span = data.subspan(ct_offset + ct_len, kAesGcmTagLength);

    std::array<std::uint8_t, kAesGcmNonceLength> nonce{};
    std::copy_n(nonce_span.begin(), kAesGcmNonceLength, nonce.begin());
    std::array<std::uint8_t, kAesGcmTagLength> tag{};
    std::copy_n(tag_span.begin(), kAesGcmTagLength, tag.begin());

    auto plaintext = decrypt_aes_256_gcm(key.bytes, nonce, ciphertext, tag, aad);
    if (!plaintext.has_value()) {
        throw std::runtime_error("sealed pairing record authentication failed");
    }

    CleanseGuard guard(*plaintext);
    return parse_plaintext(*plaintext);
}

}  // namespace aw
