#include "aw/bond_store.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "aw/crypto.hpp"

namespace aw {
namespace {

constexpr std::array<std::uint8_t, 5> kSealedBondHeader = {'A', 'W', 'B', '2', 0x01};
constexpr std::size_t kSealedBondLength =
    kSealedBondHeader.size() + kAesGcmNonceLength + BondRecord::serialized_length + kAesGcmTagLength;
constexpr std::size_t kMaxBondFileReadBytes = 4096;

class UniqueFd {
public:
    UniqueFd() = default;
    explicit UniqueFd(int fd) : fd_(fd) {}
    ~UniqueFd() { close_quietly(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            close_quietly();
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }

    [[nodiscard]] int get() const { return fd_; }
    [[nodiscard]] bool valid() const { return fd_ >= 0; }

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

void write_all_and_sync(UniqueFd& fd, std::span<const std::uint8_t> data, const std::string& path) {
    std::size_t written = 0;
    while (written < data.size()) {
        const ssize_t n = ::write(fd.get(), data.data() + written, data.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw make_errno_error("failed to write " + path, errno);
        }
        written += static_cast<std::size_t>(n);
    }

    while (::fsync(fd.get()) < 0) {
        if (errno == EINTR) {
            continue;
        }
        throw make_errno_error("failed to fsync " + path, errno);
    }

    if (fd.close_checked() < 0) {
        throw make_errno_error("failed to close " + path, errno);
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
    std::array<std::uint8_t, 512> chunk{};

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
            throw std::runtime_error("file exceeds maximum allowed size: " + path);
        }
        contents.insert(contents.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(count));
    }

    return contents;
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
        write_all_and_sync(fd, data, tmp_path);
        if (::rename(tmp_path.c_str(), path.c_str()) < 0) {
            throw make_errno_error("failed to rename " + tmp_path + " to " + path, errno);
        }
    } catch (...) {
        ::unlink(tmp_path.c_str());
        throw;
    }
}

}  // namespace

BondStoreKey load_or_create_bond_key(const std::string& path) {
    if (auto existing = read_file_bounded(path, kAes256KeyLength); existing.has_value()) {
        if (existing->size() != kAes256KeyLength) {
            OPENSSL_cleanse(existing->data(), existing->size());
            throw std::runtime_error("bond key file has unexpected length: " + path);
        }
        BondStoreKey key;
        std::copy_n(existing->begin(), kAes256KeyLength, key.bytes.begin());
        OPENSSL_cleanse(existing->data(), existing->size());
        return key;
    }

    BondStoreKey key;
    if (RAND_bytes(key.bytes.data(), static_cast<int>(key.bytes.size())) != 1) {
        OPENSSL_cleanse(key.bytes.data(), key.bytes.size());
        throw std::runtime_error("failed to generate bond store key");
    }

    int raw_fd = -1;
    do {
        raw_fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    } while (raw_fd < 0 && errno == EINTR);

    if (raw_fd < 0) {
        const int err = errno;
        OPENSSL_cleanse(key.bytes.data(), key.bytes.size());
        throw make_errno_error("failed to create bond key " + path, err);
    }

    try {
        UniqueFd fd(raw_fd);
        write_all_and_sync(fd, key.bytes, path);
    } catch (...) {
        ::unlink(path.c_str());
        OPENSSL_cleanse(key.bytes.data(), key.bytes.size());
        throw;
    }

    return key;
}

void save_bond(const std::string& path, const BondStoreKey& key, const BondRecord& record) {
    std::vector<std::uint8_t> plaintext = record.encode();
    try {
        std::array<std::uint8_t, kAesGcmNonceLength> nonce{};
        if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
            throw std::runtime_error("failed to generate AES-GCM nonce for bond");
        }

        const Aes256GcmCiphertext sealed =
            encrypt_aes_256_gcm(key.bytes, nonce, plaintext, kSealedBondHeader);
        OPENSSL_cleanse(plaintext.data(), plaintext.size());

        std::vector<std::uint8_t> wire;
        wire.reserve(kSealedBondLength);
        wire.insert(wire.end(), kSealedBondHeader.begin(), kSealedBondHeader.end());
        wire.insert(wire.end(), nonce.begin(), nonce.end());
        wire.insert(wire.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
        wire.insert(wire.end(), sealed.tag.begin(), sealed.tag.end());

        write_file_atomic(path, wire);
    } catch (...) {
        if (!plaintext.empty()) {
            OPENSSL_cleanse(plaintext.data(), plaintext.size());
        }
        throw;
    }
}

std::optional<BondRecord> load_bond(const std::string& path, const BondStoreKey& key) {
    auto file_bytes = read_file_bounded(path, kMaxBondFileReadBytes);
    if (!file_bytes.has_value()) {
        return std::nullopt;
    }

    const std::span<const std::uint8_t> data(*file_bytes);
    if (data.size() != kSealedBondLength) {
        throw std::runtime_error("sealed bond file has invalid length");
    }
    if (!std::equal(kSealedBondHeader.begin(), kSealedBondHeader.end(), data.begin())) {
        throw std::runtime_error("sealed bond file has invalid magic or version");
    }

    const auto aad = data.subspan(0, kSealedBondHeader.size());
    const auto nonce_span = data.subspan(kSealedBondHeader.size(), kAesGcmNonceLength);
    const auto ciphertext =
        data.subspan(kSealedBondHeader.size() + kAesGcmNonceLength, BondRecord::serialized_length);
    const auto tag_span =
        data.subspan(kSealedBondHeader.size() + kAesGcmNonceLength + BondRecord::serialized_length,
                     kAesGcmTagLength);

    std::array<std::uint8_t, kAesGcmNonceLength> nonce{};
    std::copy_n(nonce_span.begin(), kAesGcmNonceLength, nonce.begin());
    std::array<std::uint8_t, kAesGcmTagLength> tag{};
    std::copy_n(tag_span.begin(), kAesGcmTagLength, tag.begin());

    auto plaintext = decrypt_aes_256_gcm(key.bytes, nonce, ciphertext, tag, aad);
    if (!plaintext.has_value()) {
        throw std::runtime_error("sealed bond authentication failed");
    }

    try {
        BondRecord decoded = BondRecord::decode(*plaintext);
        OPENSSL_cleanse(plaintext->data(), plaintext->size());
        return decoded;
    } catch (...) {
        OPENSSL_cleanse(plaintext->data(), plaintext->size());
        throw;
    }
}

}  // namespace aw
