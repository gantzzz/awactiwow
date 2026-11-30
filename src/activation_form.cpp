#include "aw/activation_form.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aw {
namespace {

void secure_wipe(std::string& buf) noexcept {
    volatile char* ptr = buf.data();
    for (std::size_t i = 0; i < buf.size(); ++i) {
        ptr[i] = '\0';
    }
    buf.clear();
}

struct ScopedWipe {
    std::string& buf;
    ~ScopedWipe() { secure_wipe(buf); }
};

bool is_unreserved_form_byte(unsigned char ch) {
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
        return true;
    }
    return ch == '-' || ch == '_' || ch == '.' || ch == '*';
}

void append_form_encoded(std::string& out, std::string_view input) {
    static constexpr char kHexDigits[] = "0123456789ABCDEF";
    for (unsigned char ch : input) {
        if (is_unreserved_form_byte(ch)) {
            out.push_back(static_cast<char>(ch));
        } else if (ch == ' ') {
            out.push_back('+');
        } else {
            out.push_back('%');
            out.push_back(kHexDigits[(ch >> 4) & 0x0F]);
            out.push_back(kHexDigits[ch & 0x0F]);
        }
    }
}

int base64_decode_sextet(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return ch - 'A';
    }
    if (ch >= 'a' && ch <= 'z') {
        return 26 + (ch - 'a');
    }
    if (ch >= '0' && ch <= '9') {
        return 52 + (ch - '0');
    }
    if (ch == '+') {
        return 62;
    }
    if (ch == '/') {
        return 63;
    }
    return -1;
}

std::string strict_base64_decode(std::string_view input) {
    if (input.empty() || (input.size() % 4) != 0) {
        throw std::invalid_argument("activation_info_base64 length must be a positive multiple of 4");
    }

    std::string decoded;
    ScopedWipe decoded_guard{decoded};
    decoded.reserve((input.size() / 4) * 3);

    for (std::size_t i = 0; i < input.size(); i += 4) {
        const bool is_last = (i + 4 == input.size());
        const unsigned char c0 = static_cast<unsigned char>(input[i]);
        const unsigned char c1 = static_cast<unsigned char>(input[i + 1]);
        const unsigned char c2 = static_cast<unsigned char>(input[i + 2]);
        const unsigned char c3 = static_cast<unsigned char>(input[i + 3]);

        const int v0 = base64_decode_sextet(c0);
        const int v1 = base64_decode_sextet(c1);
        if (v0 < 0 || v1 < 0) {
            throw std::invalid_argument("invalid base64 character in activation_info_base64");
        }

        if (c2 == '=') {
            if (!is_last || c3 != '=') {
                throw std::invalid_argument("invalid base64 padding in activation_info_base64");
            }
            if ((v1 & 0x0F) != 0) {
                throw std::invalid_argument("non-zero unused bits in base64 padding");
            }
            decoded.push_back(static_cast<char>((v0 << 2) | (v1 >> 4)));
            break;
        }

        const int v2 = base64_decode_sextet(c2);
        if (v2 < 0) {
            throw std::invalid_argument("invalid base64 character in activation_info_base64");
        }

        if (c3 == '=') {
            if (!is_last) {
                throw std::invalid_argument("invalid base64 padding in activation_info_base64");
            }
            if ((v2 & 0x03) != 0) {
                throw std::invalid_argument("non-zero unused bits in base64 padding");
            }
            decoded.push_back(static_cast<char>((v0 << 2) | (v1 >> 4)));
            decoded.push_back(static_cast<char>(((v1 & 0x0F) << 4) | (v2 >> 2)));
            break;
        }

        const int v3 = base64_decode_sextet(c3);
        if (v3 < 0) {
            throw std::invalid_argument("invalid base64 character in activation_info_base64");
        }
        decoded.push_back(static_cast<char>((v0 << 2) | (v1 >> 4)));
        decoded.push_back(static_cast<char>(((v1 & 0x0F) << 4) | (v2 >> 2)));
        decoded.push_back(static_cast<char>(((v2 & 0x03) << 6) | v3));
    }

    std::string result = std::move(decoded);
    return result;
}

}  // namespace

std::vector<std::uint8_t> activation_submit_body(std::string_view activation_info_base64,
                                                 std::span<const ActivationFormField> fields) {
    if (activation_info_base64.empty()) {
        throw std::invalid_argument("activation_info_base64 must not be empty");
    }
    for (const auto& field : fields) {
        if (field.name.empty() || field.name == "activation-info" ||
            field.name == "activation-info-base64") {
            throw std::invalid_argument("invalid activation form field name");
        }
    }

    std::string form;
    ScopedWipe form_guard{form};
    form.reserve(32 + activation_info_base64.size() * 2);

    form.append("activation-info-base64=");
    append_form_encoded(form, activation_info_base64);

    for (const auto& field : fields) {
        form.push_back('&');
        append_form_encoded(form, field.name);
        form.push_back('=');
        append_form_encoded(form, field.value);
    }

    return std::vector<std::uint8_t>(form.begin(), form.end());
}

std::vector<std::uint8_t> activation_retry_body(std::string_view activation_info_base64) {
    if (activation_info_base64.empty()) {
        throw std::invalid_argument("activation_info_base64 must not be empty");
    }

    std::string decoded_xml = strict_base64_decode(activation_info_base64);
    ScopedWipe xml_guard{decoded_xml};

    std::string form;
    ScopedWipe form_guard{form};
    form.reserve(16 + decoded_xml.size() * 2);
    form.append("activation-info=");
    append_form_encoded(form, decoded_xml);

    return std::vector<std::uint8_t>(form.begin(), form.end());
}

}  // namespace aw
