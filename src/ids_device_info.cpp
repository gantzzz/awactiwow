#include "aw/ids_device_info.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include "aw/bplist.hpp"

namespace aw {
namespace {

constexpr std::size_t kMaxAcceptPayloadBytes = 32U * 1024U;
constexpr std::size_t kMaxWatchRequests = 16U;
constexpr std::size_t kMaxPemFileBytes = 256U * 1024U;
constexpr std::size_t kEcUncompressedPointBytes = 65U;

struct BioDeleter {
    void operator()(BIO* bio) const noexcept { BIO_free(bio); }
};
struct PkeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept { EVP_PKEY_free(pkey); }
};
using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

void append_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void append_der_length(std::vector<std::uint8_t>& out, std::size_t len) {
    if (len < 0x80U) {
        out.push_back(static_cast<std::uint8_t>(len));
        return;
    }
    if (len <= 0xffU) {
        out.push_back(0x81U);
        out.push_back(static_cast<std::uint8_t>(len));
        return;
    }
    if (len <= 0xffffU) {
        out.push_back(0x82U);
        append_be16(out, static_cast<std::uint16_t>(len));
        return;
    }
    throw std::invalid_argument("ids_device_info: DER length exceeds 65535");
}

void append_tagged_blob(std::vector<std::uint8_t>& out, std::span<const std::uint8_t> blob) {
    out.push_back(0x81U);
    append_der_length(out, 2U + blob.size());
    append_be16(out, static_cast<std::uint16_t>(blob.size()));
    out.insert(out.end(), blob.begin(), blob.end());
}

[[nodiscard]] std::string format_uppercase_uuid(std::span<const std::uint8_t, 16> raw) {
    static constexpr char kUpperHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        out.push_back(kUpperHex[(raw[i] >> 4) & 0x0fU]);
        out.push_back(kUpperHex[raw[i] & 0x0fU]);
    }
    return out;
}

[[nodiscard]] std::string generate_uppercase_uuid_v4() {
    std::array<std::uint8_t, 16> raw{};
    if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
        throw std::runtime_error("ids_device_info: RAND_bytes failed");
    }
    raw[6] = static_cast<std::uint8_t>((raw[6] & 0x0fU) | 0x40U);
    raw[8] = static_cast<std::uint8_t>((raw[8] & 0x3fU) | 0x80U);
    return format_uppercase_uuid(raw);
}

[[nodiscard]] bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] const BplistValue* find_dict_value(const BplistValue& dict, std::string_view key) noexcept {
    if (dict.type != BplistValue::Type::dictionary) {
        return nullptr;
    }
    for (const auto& entry : dict.dictionary) {
        if (entry.key == key) {
            return &entry.value;
        }
    }
    return nullptr;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> extract_ec_uncompressed_point(EVP_PKEY* pkey) {
    if (pkey == nullptr || EVP_PKEY_is_a(pkey, "EC") != 1 || EVP_PKEY_get_bits(pkey) != 256) {
        return std::nullopt;
    }
    (void)EVP_PKEY_set_utf8_string_param(pkey, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                         OSSL_PKEY_EC_POINT_CONVERSION_FORMAT_UNCOMPRESSED);
    unsigned char* raw = nullptr;
    const std::size_t len = EVP_PKEY_get1_encoded_public_key(pkey, &raw);
    if (raw == nullptr) {
        ERR_clear_error();
        return std::nullopt;
    }
    std::vector<std::uint8_t> point(raw, raw + len);
    OPENSSL_free(raw);
    if (point.size() != kEcUncompressedPointBytes || point[0] != 0x04U) {
        return std::nullopt;
    }
    return point;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> extract_rsa_pkcs1_der(EVP_PKEY* pkey) {
    if (pkey == nullptr || EVP_PKEY_is_a(pkey, "RSA") != 1) {
        return std::nullopt;
    }
    const int der_len = i2d_PublicKey(pkey, nullptr);
    if (der_len <= 0 || der_len > 65535) {
        ERR_clear_error();
        return std::nullopt;
    }
    std::vector<std::uint8_t> der(static_cast<std::size_t>(der_len));
    unsigned char* ptr = der.data();
    if (i2d_PublicKey(pkey, &ptr) != der_len) {
        ERR_clear_error();
        return std::nullopt;
    }
    return der;
}

[[nodiscard]] std::optional<std::string> export_private_pem(EVP_PKEY* pkey) {
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio) {
        return std::nullopt;
    }
    if (PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        ERR_clear_error();
        return std::nullopt;
    }
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    if (mem == nullptr || mem->data == nullptr || mem->length == 0) {
        return std::nullopt;
    }
    return std::string(mem->data, mem->length);
}

[[nodiscard]] std::optional<IdsProtectionIdentity> build_identity_from_keys(
    const std::array<PkeyPtr, 6>& keys) {
    IdsProtectionIdentity id;
    for (std::size_t cls = 0; cls < 3; ++cls) {
        EVP_PKEY* ec_key = keys[cls * 2].get();
        EVP_PKEY* rsa_key = keys[cls * 2 + 1].get();

        auto ec_point = extract_ec_uncompressed_point(ec_key);
        auto rsa_der = extract_rsa_pkcs1_der(rsa_key);
        auto ec_pem = export_private_pem(ec_key);
        auto rsa_pem = export_private_pem(rsa_key);
        if (!ec_point || !rsa_der || !ec_pem || !rsa_pem) {
            return std::nullopt;
        }
        id.public_identity[cls] = encode_ids_public_identity(*ec_point, *rsa_der);
        id.ec_private_pem[cls] = std::move(*ec_pem);
        id.rsa_private_pem[cls] = std::move(*rsa_pem);
    }
    return id;
}

[[nodiscard]] std::optional<IdsProtectionIdentity> try_load_identity(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        return std::nullopt;
    }
    const std::ifstream::pos_type size = file.tellg();
    if (size <= 0 || static_cast<std::size_t>(size) > kMaxPemFileBytes) {
        return std::nullopt;
    }
    file.seekg(0, std::ios::beg);
    std::string contents(static_cast<std::size_t>(size), '\0');
    if (!file.read(contents.data(), size)) {
        return std::nullopt;
    }

    BioPtr bio(BIO_new_mem_buf(contents.data(), static_cast<int>(contents.size())));
    if (!bio) {
        return std::nullopt;
    }

    std::array<PkeyPtr, 6> keys;
    for (std::size_t i = 0; i < 6; ++i) {
        keys[i].reset(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
        if (!keys[i]) {
            ERR_clear_error();
            return std::nullopt;
        }
        const bool want_ec = (i % 2 == 0);
        if (EVP_PKEY_is_a(keys[i].get(), want_ec ? "EC" : "RSA") != 1) {
            return std::nullopt;
        }
    }

    // Reject files containing extra private key blocks.
    PkeyPtr extra(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    ERR_clear_error();
    if (extra) {
        return std::nullopt;
    }

    return build_identity_from_keys(keys);
}

[[nodiscard]] bool write_file_atomic_0600(const std::string& path, std::string_view content) {
    const std::string tmp_path = path + ".tmp";
    const int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        std::fprintf(stderr, "ids_device_info: failed to open %s: %s\n", tmp_path.c_str(), std::strerror(errno));
        return false;
    }

    std::size_t written = 0;
    while (written < content.size()) {
        const ssize_t n = ::write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::fprintf(stderr, "ids_device_info: failed to write %s: %s\n", tmp_path.c_str(),
                         std::strerror(errno));
            ::close(fd);
            ::unlink(tmp_path.c_str());
            return false;
        }
        written += static_cast<std::size_t>(n);
    }

    if (::close(fd) != 0) {
        std::fprintf(stderr, "ids_device_info: failed to close %s: %s\n", tmp_path.c_str(), std::strerror(errno));
        ::unlink(tmp_path.c_str());
        return false;
    }
    if (std::rename(tmp_path.c_str(), path.c_str()) != 0) {
        std::fprintf(stderr, "ids_device_info: failed to rename %s to %s: %s\n",
                     tmp_path.c_str(), path.c_str(), std::strerror(errno));
        ::unlink(tmp_path.c_str());
        return false;
    }
    return true;
}

}  // namespace

std::vector<std::uint8_t> encode_ids_public_identity(std::span<const std::uint8_t> ec_point,
                                                     std::span<const std::uint8_t> rsa_pkcs1_der) {
    if (ec_point.size() != kEcUncompressedPointBytes || ec_point[0] != 0x04U) {
        throw std::invalid_argument("ids_device_info: ec_point must be 65-byte uncompressed P-256 point");
    }
    if (rsa_pkcs1_der.empty() || rsa_pkcs1_der.size() > 65535U) {
        throw std::invalid_argument("ids_device_info: rsa_pkcs1_der length out of range 1..65535");
    }

    std::vector<std::uint8_t> inner;
    inner.reserve(2 + 2 + ec_point.size() + 4 + 2 + rsa_pkcs1_der.size());
    append_tagged_blob(inner, ec_point);
    append_tagged_blob(inner, rsa_pkcs1_der);

    std::vector<std::uint8_t> der;
    der.reserve(4 + inner.size());
    der.push_back(0x30U);
    append_der_length(der, inner.size());
    der.insert(der.end(), inner.begin(), inner.end());
    return der;
}

IdsProtectionIdentity load_or_create_ids_protection_identity(const std::string& path) {
    if (auto existing = try_load_identity(path)) {
        return *existing;
    }

    std::array<PkeyPtr, 6> keys;
    for (std::size_t cls = 0; cls < 3; ++cls) {
        keys[cls * 2].reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"));
        keys[cls * 2 + 1].reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(1280)));
        if (!keys[cls * 2] || !keys[cls * 2 + 1]) {
            ERR_clear_error();
            throw std::runtime_error("ids_device_info: OpenSSL key generation failed");
        }
    }

    auto generated = build_identity_from_keys(keys);
    if (!generated) {
        throw std::runtime_error("ids_device_info: failed to export generated identity");
    }

    std::string combined_pem;
    for (std::size_t cls = 0; cls < 3; ++cls) {
        combined_pem += generated->ec_private_pem[cls];
        combined_pem += generated->rsa_private_pem[cls];
    }
    (void)write_file_atomic_0600(path, combined_pem);
    return *generated;
}

IdsDeviceInfoExchange::IdsDeviceInfoExchange(std::array<std::uint8_t, 16> local_identifier,
                                             const IdsProtectionIdentity& identity)
    : local_identifier_(local_identifier),
      identity_(&identity),
      request_id_(generate_uppercase_uuid_v4()) {}

std::vector<std::uint8_t> IdsDeviceInfoExchange::begin() {
    if (started_) {
        return {};
    }
    started_ = true;

    std::vector<BplistValue::Entry> entries;
    entries.push_back({"command", BplistValue::make_integer(static_cast<std::int64_t>(kIdsCredentialsRequestDeviceInfo))});
    entries.push_back({"unique-id", BplistValue::make_string(request_id_)});
    return encode_bplist(BplistValue::make_dictionary(std::move(entries)));
}

std::optional<std::vector<std::uint8_t>> IdsDeviceInfoExchange::accept(
    std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxAcceptPayloadBytes) {
        throw std::runtime_error("ids_device_info: payload exceeds 32 KiB limit");
    }

    BplistValue root;
    try {
        root = decode_bplist(payload);
    } catch (const std::runtime_error&) {
        throw;
    } catch (const std::exception& ex) {
        throw std::runtime_error(ex.what());
    }

    if (root.type != BplistValue::Type::dictionary) {
        throw std::runtime_error("ids_device_info: payload root must be a dictionary");
    }
    const BplistValue* command_val = find_dict_value(root, "command");
    if (command_val == nullptr || command_val->type != BplistValue::Type::integer) {
        throw std::runtime_error("ids_device_info: missing integer command");
    }
    const BplistValue* unique_id_val = find_dict_value(root, "unique-id");
    if (unique_id_val == nullptr || unique_id_val->type != BplistValue::Type::string) {
        throw std::runtime_error("ids_device_info: missing string unique-id");
    }

    if (command_val->integer == static_cast<std::int64_t>(kIdsCredentialsRequestDeviceInfo)) {
        if (watch_requests_ >= kMaxWatchRequests) {
            throw std::runtime_error("ids_device_info: Watch device-info request limit exceeded");
        }
        ++watch_requests_;

        const std::string local_uuid = format_uppercase_uuid(local_identifier_);

        auto make_data_value = [](const std::vector<std::uint8_t>& bytes) {
            BplistValue val;
            val.type = BplistValue::Type::data;
            val.data = bytes;
            return val;
        };

        std::vector<BplistValue::Entry> private_data;
        private_data.push_back({"v", BplistValue::make_string("1")});
        private_data.push_back({"pn", BplistValue::make_string("iPhone OS")});
        private_data.push_back({"pv", BplistValue::make_string("26.6")});
        private_data.push_back({"pb", BplistValue::make_string("23G71")});
        private_data.push_back({"ap", BplistValue::make_string("1")});
        private_data.push_back({"h", BplistValue::make_string("1")});
        private_data.push_back({"t", BplistValue::make_string("1")});
        private_data.push_back({"s", BplistValue::make_string("1")});
        private_data.push_back({"m", BplistValue::make_string("1")});
        private_data.push_back({"p", BplistValue::make_string("1")});
        private_data.push_back({"c", BplistValue::make_string("1")});
        private_data.push_back({"ec", BplistValue::make_string("8")});
        private_data.push_back({"u", BplistValue::make_string(local_uuid)});

        std::vector<BplistValue::Entry> response;
        response.push_back({"command", BplistValue::make_integer(static_cast<std::int64_t>(kIdsCredentialsResponseDeviceInfo))});
        response.push_back({"unique-id", BplistValue::make_string(unique_id_val->string)});
        response.push_back({"identifier", BplistValue::make_string(local_uuid)});
        response.push_back({"encryption-key", make_data_value(identity_->public_identity[2])});
        response.push_back({"encryption-class-a-key", make_data_value(identity_->public_identity[0])});
        response.push_back({"encryption-class-c-key", make_data_value(identity_->public_identity[1])});
        response.push_back({"success", BplistValue::make_boolean(true)});
        response.push_back({"private-device-data", BplistValue::make_dictionary(std::move(private_data))});
        response.push_back({"device-name", BplistValue::make_string("iPhone")});
        response.push_back({"hardware-version", BplistValue::make_string("iPhone18,1")});
        return encode_bplist(BplistValue::make_dictionary(std::move(response)));
    }

    if (command_val->integer == static_cast<std::int64_t>(kIdsCredentialsResponseDeviceInfo)) {
        if (!started_ || !ascii_iequals(unique_id_val->string, request_id_)) {
            return std::nullopt;
        }
        const BplistValue* success_val = find_dict_value(root, "success");
        if (success_val == nullptr || success_val->type != BplistValue::Type::boolean || !success_val->boolean) {
            throw std::runtime_error("ids_device_info: Watch response did not report success=true");
        }
        const BplistValue* identifier_val = find_dict_value(root, "identifier");
        if (identifier_val == nullptr || identifier_val->type != BplistValue::Type::string) {
            throw std::runtime_error("ids_device_info: Watch response missing string identifier");
        }
        peer_info_received_ = true;
        return std::nullopt;
    }

    return std::nullopt;
}

}  // namespace aw
