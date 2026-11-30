#include "aw/activation_proxy.hpp"

#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr int kDefaultTimeoutMs = 30000;
constexpr int kMinTimeoutMs = 5000;
constexpr int kMaxTimeoutMs = 120000;
constexpr int kMaxTransportAttempts = 2;
constexpr std::size_t kMaxRawResponseBytes = kActivationMaxResponseLength + 65536;

char ascii_tolower(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch - 'A' + 'a');
    }
    return static_cast<char>(ch);
}

bool ascii_iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_tolower(static_cast<unsigned char>(a[i])) !=
            ascii_tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool ascii_icontains(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) {
        return true;
    }
    if (needle.size() > haystack.size()) {
        return false;
    }
    for (std::size_t i = 0; i <= haystack.size() - needle.size(); ++i) {
        if (ascii_iequals(haystack.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

std::string_view trim_http_ows(std::string_view sv) {
    constexpr std::string_view kTrim = " \t\r";
    const std::size_t first = sv.find_first_not_of(kTrim);
    if (first == std::string_view::npos) {
        return {};
    }
    const std::size_t last = sv.find_last_not_of(kTrim);
    return sv.substr(first, last - first + 1);
}

struct ParsedHttpsUrl {
    std::string host;
    std::string connect_host;
    std::string port;
    std::string target;
    std::string origin;
};

ParsedHttpsUrl parse_https_url(std::string_view url) {
    constexpr std::string_view kPrefix = "https://";
    if (!url.starts_with(kPrefix)) {
        throw std::runtime_error("URL must begin with https://");
    }

    const std::string_view rest = url.substr(kPrefix.size());
    const std::size_t slash_pos = rest.find('/');
    const std::string_view authority =
        (slash_pos == std::string_view::npos) ? rest : rest.substr(0, slash_pos);
    const std::string_view target =
        (slash_pos == std::string_view::npos) ? std::string_view("/") : rest.substr(slash_pos);

    if (authority.empty()) {
        throw std::runtime_error("HTTPS URL missing host");
    }

    std::string_view host_part = authority;
    std::string_view port_part = "443";

    if (authority.front() == '[') {
        const std::size_t close_bracket = authority.find(']');
        if (close_bracket == std::string_view::npos) {
            throw std::runtime_error("HTTPS URL has malformed IPv6 literal");
        }
        host_part = authority.substr(0, close_bracket + 1);
        if (close_bracket + 1 < authority.size()) {
            if (authority[close_bracket + 1] != ':') {
                throw std::runtime_error("HTTPS URL has invalid authority after IPv6 literal");
            }
            port_part = authority.substr(close_bracket + 2);
            if (port_part.empty()) {
                throw std::runtime_error("HTTPS URL has empty port");
            }
        }
    } else {
        const std::size_t colon_pos = authority.rfind(':');
        if (colon_pos != std::string_view::npos) {
            host_part = authority.substr(0, colon_pos);
            port_part = authority.substr(colon_pos + 1);
            if (port_part.empty()) {
                throw std::runtime_error("HTTPS URL has empty port");
            }
        }
    }

    if (host_part.empty()) {
        throw std::runtime_error("HTTPS URL has empty host");
    }

    for (unsigned char ch : port_part) {
        if (ch < '0' || ch > '9') {
            throw std::runtime_error("HTTPS URL port contains non-digits");
        }
    }
    unsigned int port_num = 0;
    const auto [p_ptr, p_ec] =
        std::from_chars(port_part.data(), port_part.data() + port_part.size(), port_num);
    if (p_ec != std::errc{} || p_ptr != port_part.data() + port_part.size() || port_num == 0 ||
        port_num > 65535) {
        throw std::runtime_error("HTTPS URL port out of range");
    }

    ParsedHttpsUrl parsed;
    parsed.host = std::string(host_part);
    if (host_part.size() >= 2 && host_part.front() == '[' && host_part.back() == ']') {
        parsed.connect_host = std::string(host_part.substr(1, host_part.size() - 2));
    } else {
        parsed.connect_host = parsed.host;
    }
    parsed.port = std::string(port_part);
    parsed.target = std::string(target);
    parsed.origin = "https://" + parsed.host;
    if (parsed.port != "443") {
        parsed.origin.push_back(':');
        parsed.origin.append(parsed.port);
    }
    return parsed;
}

bool parse_decimal_size(std::string_view sv, std::size_t& out) {
    const std::string_view trimmed = trim_http_ows(sv);
    if (trimmed.empty()) {
        return false;
    }
    for (unsigned char ch : trimmed) {
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    std::size_t val = 0;
    const auto [ptr, ec] = std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), val);
    if (ec != std::errc{} || ptr != trimmed.data() + trimmed.size()) {
        return false;
    }
    out = val;
    return true;
}

bool parse_chunk_size_line(std::string_view line, std::size_t& out) {
    const std::size_t semi = line.find(';');
    if (semi != std::string_view::npos) {
        line = line.substr(0, semi);
    }
    line = trim_http_ows(line);
    if (line.empty()) {
        return false;
    }
    for (unsigned char ch : line) {
        if (!std::isxdigit(ch)) {
            return false;
        }
    }
    std::size_t val = 0;
    const auto [ptr, ec] = std::from_chars(line.data(), line.data() + line.size(), val, 16);
    if (ec != std::errc{} || ptr != line.data() + line.size()) {
        return false;
    }
    out = val;
    return true;
}

struct HeaderScanInfo {
    bool has_chunked = false;
    bool has_content_length = false;
    std::string_view content_length_value;
};

HeaderScanInfo scan_headers_for_framing(std::string_view header_block) {
    HeaderScanInfo info;
    const std::size_t first_crlf = header_block.find("\r\n");
    if (first_crlf == std::string_view::npos) {
        return info;
    }
    std::size_t pos = first_crlf + 2;
    while (pos < header_block.size()) {
        const std::size_t next_crlf = header_block.find("\r\n", pos);
        const std::string_view line = (next_crlf == std::string_view::npos)
                                          ? header_block.substr(pos)
                                          : header_block.substr(pos, next_crlf - pos);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            const std::string_view name = line.substr(0, colon);
            const std::string_view value = trim_http_ows(line.substr(colon + 1));
            if (ascii_iequals(name, "Transfer-Encoding") && ascii_icontains(value, "chunked")) {
                info.has_chunked = true;
            } else if (ascii_iequals(name, "Content-Length")) {
                info.has_content_length = true;
                info.content_length_value = value;
            }
        }
        if (next_crlf == std::string_view::npos) {
            break;
        }
        pos = next_crlf + 2;
    }
    return info;
}

struct UniqueFd {
    int fd = -1;
    ~UniqueFd() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
    UniqueFd() = default;
    explicit UniqueFd(int f) : fd(f) {}
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& other) noexcept : fd(other.fd) { other.fd = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            if (fd >= 0) {
                ::close(fd);
            }
            fd = other.fd;
            other.fd = -1;
        }
        return *this;
    }
};

struct SslCtxDeleter {
    void operator()(SSL_CTX* ctx) const noexcept { SSL_CTX_free(ctx); }
};

struct SslDeleter {
    void operator()(SSL* ssl) const noexcept { SSL_free(ssl); }
};

int remaining_ms(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (ms > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(ms);
}

void wait_fd(int fd, short events, std::chrono::steady_clock::time_point deadline) {
    while (true) {
        const int timeout = remaining_ms(deadline);
        if (timeout <= 0) {
            throw std::runtime_error("TLS exchange timed out");
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        const int rc = ::poll(&pfd, 1, timeout);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::runtime_error(std::string("poll failed: ") + std::strerror(errno));
        }
        if (rc == 0) {
            throw std::runtime_error("TLS exchange timed out");
        }
        return;
    }
}

UniqueFd connect_tcp_nonblocking(const std::string& host,
                                 const std::string& port,
                                 std::chrono::steady_clock::time_point deadline) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* raw_res = nullptr;
    const int gai_rc = ::getaddrinfo(host.c_str(), port.c_str(), &hints, &raw_res);
    if (gai_rc != 0) {
        throw std::runtime_error(std::string("DNS resolution failed: ") + ::gai_strerror(gai_rc));
    }
    std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> res(raw_res, &::freeaddrinfo);

    std::string last_error = "no addresses resolved";
    for (addrinfo* rp = res.get(); rp != nullptr; rp = rp->ai_next) {
        UniqueFd sock(::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol));
        if (sock.fd < 0) {
            last_error = std::strerror(errno);
            continue;
        }
#ifdef SO_NOSIGPIPE
        int one = 1;
        ::setsockopt(sock.fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        const int flags = ::fcntl(sock.fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(sock.fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            last_error = std::strerror(errno);
            continue;
        }

        const int conn_rc = ::connect(sock.fd, rp->ai_addr, rp->ai_addrlen);
        if (conn_rc == 0) {
            return sock;
        }
        if (errno != EINPROGRESS) {
            last_error = std::strerror(errno);
            continue;
        }

        try {
            wait_fd(sock.fd, POLLOUT, deadline);
        } catch (const std::exception& e) {
            last_error = e.what();
            continue;
        }

        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (::getsockopt(sock.fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0) {
            last_error = std::strerror(errno);
            continue;
        }
        if (so_err != 0) {
            last_error = std::strerror(so_err);
            continue;
        }
        return sock;
    }

    throw std::runtime_error("TCP connect failed: " + last_error);
}

std::string format_openssl_error(const char* prefix) {
    const unsigned long err = ERR_get_error();
    if (err == 0) {
        return std::string(prefix);
    }
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(prefix) + ": " + buf;
}

ActivationHttpResponse perform_single_https_exchange(const std::string& url,
                                                     const std::string& method,
                                                     const std::vector<std::pair<std::string, std::string>>& headers,
                                                     std::span<const std::uint8_t> body,
                                                     int timeout_ms) {
    const ParsedHttpsUrl parsed = parse_https_url(url);
    const std::string wire_request = serialize_http_request(url, method, headers, body);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    UniqueFd sock = connect_tcp_nonblocking(parsed.connect_host, parsed.port, deadline);

    std::unique_ptr<SSL_CTX, SslCtxDeleter> ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx) {
        throw std::runtime_error(format_openssl_error("SSL_CTX_new failed"));
    }
    if (SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) != 1) {
        throw std::runtime_error(format_openssl_error("SSL_CTX_set_min_proto_version failed"));
    }
    SSL_CTX_set_default_verify_paths(ctx.get());
    if (SSL_CTX_load_verify_locations(ctx.get(), "/etc/ssl/certs/ca-certificates.crt", nullptr) != 1) {
        ERR_clear_error();
        SSL_CTX_load_verify_locations(ctx.get(), "/etc/ssl/cert.pem", nullptr);
        ERR_clear_error();
    }
    SSL_CTX_load_verify_locations(ctx.get(), nullptr, "/etc/ssl/certs");
    ERR_clear_error();
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);

    std::unique_ptr<SSL, SslDeleter> ssl(SSL_new(ctx.get()));
    if (!ssl) {
        throw std::runtime_error(format_openssl_error("SSL_new failed"));
    }
    if (SSL_set_tlsext_host_name(ssl.get(), parsed.connect_host.c_str()) != 1) {
        throw std::runtime_error(format_openssl_error("SSL_set_tlsext_host_name failed"));
    }
    SSL_set_hostflags(ssl.get(), X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (SSL_set1_host(ssl.get(), parsed.connect_host.c_str()) != 1) {
        throw std::runtime_error(format_openssl_error("SSL_set1_host failed"));
    }
    if (SSL_set_fd(ssl.get(), sock.fd) != 1) {
        throw std::runtime_error(format_openssl_error("SSL_set_fd failed"));
    }

    while (true) {
        const int rc = SSL_connect(ssl.get());
        if (rc == 1) {
            break;
        }
        const int err = SSL_get_error(ssl.get(), rc);
        if (err == SSL_ERROR_WANT_READ) {
            wait_fd(sock.fd, POLLIN, deadline);
        } else if (err == SSL_ERROR_WANT_WRITE) {
            wait_fd(sock.fd, POLLOUT, deadline);
        } else {
            throw std::runtime_error(format_openssl_error("TLS handshake failed"));
        }
    }

    if (SSL_get_verify_result(ssl.get()) != X509_V_OK) {
        throw std::runtime_error("TLS certificate verification failed");
    }

    std::size_t written = 0;
    while (written < wire_request.size()) {
        const std::size_t remaining = wire_request.size() - written;
        const int chunk = static_cast<int>(std::min<std::size_t>(remaining, 65536));
        const int rc = SSL_write(ssl.get(), wire_request.data() + written, chunk);
        if (rc > 0) {
            written += static_cast<std::size_t>(rc);
            continue;
        }
        const int err = SSL_get_error(ssl.get(), rc);
        if (err == SSL_ERROR_WANT_READ) {
            wait_fd(sock.fd, POLLIN, deadline);
        } else if (err == SSL_ERROR_WANT_WRITE) {
            wait_fd(sock.fd, POLLOUT, deadline);
        } else {
            throw std::runtime_error(format_openssl_error("TLS write failed"));
        }
    }

    std::vector<std::uint8_t> raw;
    raw.reserve(4096);
    std::uint8_t buf[8192];

    while (true) {
        const int rc = SSL_read(ssl.get(), buf, sizeof(buf));
        if (rc > 0) {
            const std::size_t n = static_cast<std::size_t>(rc);
            if (raw.size() + n > kMaxRawResponseBytes) {
                throw std::runtime_error("activation HTTP response exceeds size limit");
            }
            raw.insert(raw.end(), buf, buf + n);
            if (response_complete(raw)) {
                break;
            }
            continue;
        }
        const int err = SSL_get_error(ssl.get(), rc);
        if (err == SSL_ERROR_ZERO_RETURN) {
            break;
        }
        if (err == SSL_ERROR_WANT_READ) {
            wait_fd(sock.fd, POLLIN, deadline);
        } else if (err == SSL_ERROR_WANT_WRITE) {
            wait_fd(sock.fd, POLLOUT, deadline);
        } else if (err == SSL_ERROR_SYSCALL && rc == 0 && !raw.empty()) {
            break;
        } else {
            throw std::runtime_error(format_openssl_error("TLS read failed"));
        }
    }

    SSL_shutdown(ssl.get());
    return parse_http_response(raw);
}

}  // namespace

ActivationRequestKind classify_activation_request(std::string_view url,
                                                  ActivationRequestKind fallback) {
    if (url.find("drmHandshake") != std::string_view::npos) {
        return ActivationRequestKind::session;
    }
    if (url.find("deviceActivation") != std::string_view::npos) {
        return ActivationRequestKind::activation;
    }
    return fallback;
}

std::string serialize_http_request(std::string_view url,
                                   std::string_view method,
                                   const std::vector<std::pair<std::string, std::string>>& headers,
                                   std::span<const std::uint8_t> body) {
    const ParsedHttpsUrl parsed = parse_https_url(url);
    const std::string_view effective_method = method.empty() ? std::string_view("POST") : method;

    std::string out;
    out.reserve(256 + body.size());
    out.append(effective_method);
    out.push_back(' ');
    out.append(parsed.target);
    out.append(" HTTP/1.1\r\n");

    out.append("Host: ");
    out.append(parsed.host);
    if (parsed.port != "443") {
        out.push_back(':');
        out.append(parsed.port);
    }
    out.append("\r\n");

    for (const auto& [name, value] : headers) {
        if (ascii_iequals(name, "Host") || ascii_iequals(name, "Content-Length") ||
            ascii_iequals(name, "Connection") || ascii_iequals(name, kActivationMediumHeader)) {
            continue;
        }
        out.append(name);
        out.append(": ");
        out.append(value);
        out.append("\r\n");
    }

    out.append(kActivationMediumHeader);
    out.append(": ");
    out.append(kActivationMediumValue);
    out.append("\r\n");

    if (!body.empty()) {
        out.append("Content-Length: ");
        out.append(std::to_string(body.size()));
        out.append("\r\n");
    }

    out.append("Connection: close\r\n\r\n");
    if (!body.empty()) {
        out.append(reinterpret_cast<const char*>(body.data()), body.size());
    }
    return out;
}

bool response_complete(std::span<const std::uint8_t> raw) {
    const std::string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    const std::size_t header_end = sv.find("\r\n\r\n");
    if (header_end == std::string_view::npos) {
        return false;
    }

    const HeaderScanInfo info = scan_headers_for_framing(sv.substr(0, header_end));
    const std::string_view body = sv.substr(header_end + 4);

    if (info.has_chunked) {
        std::size_t pos = 0;
        while (true) {
            const std::size_t crlf = body.find("\r\n", pos);
            if (crlf == std::string_view::npos) {
                return false;
            }
            std::size_t chunk_size = 0;
            if (!parse_chunk_size_line(body.substr(pos, crlf - pos), chunk_size)) {
                return false;
            }
            pos = crlf + 2;
            if (chunk_size == 0) {
                return true;
            }
            if (chunk_size > body.size() - pos || body.size() - pos - chunk_size < 2) {
                return false;
            }
            if (body[pos + chunk_size] != '\r' || body[pos + chunk_size + 1] != '\n') {
                return false;
            }
            pos += chunk_size + 2;
        }
    }

    if (info.has_content_length) {
        std::size_t content_length = 0;
        if (!parse_decimal_size(info.content_length_value, content_length)) {
            return false;
        }
        return body.size() >= content_length;
    }

    return false;
}

ActivationHttpResponse parse_http_response(std::span<const std::uint8_t> raw) {
    if (raw.size() < 12) {
        throw std::runtime_error("HTTP response too short");
    }
    const std::string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    const std::size_t header_end = sv.find("\r\n\r\n");
    if (header_end == std::string_view::npos) {
        throw std::runtime_error("HTTP response missing header terminator");
    }

    const std::size_t status_end = sv.find("\r\n");
    if (status_end == std::string_view::npos || status_end > header_end) {
        throw std::runtime_error("HTTP response missing status line");
    }
    const std::string_view status_line = sv.substr(0, status_end);
    if (!status_line.starts_with("HTTP/")) {
        throw std::runtime_error("HTTP response status line does not start with HTTP/");
    }
    const std::size_t space_pos = status_line.find(' ');
    if (space_pos == std::string_view::npos || space_pos + 4 > status_line.size()) {
        throw std::runtime_error("HTTP response status line missing status code");
    }
    const std::string_view code_sv = status_line.substr(space_pos + 1, 3);
    for (unsigned char ch : code_sv) {
        if (ch < '0' || ch > '9') {
            throw std::runtime_error("HTTP response status code is not 3 digits");
        }
    }
    if (space_pos + 4 < status_line.size() && status_line[space_pos + 4] != ' ') {
        throw std::runtime_error("HTTP response status code not delimited");
    }

    int status_code = 0;
    const auto [c_ptr, c_ec] =
        std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), status_code);
    if (c_ec != std::errc{} || c_ptr != code_sv.data() + code_sv.size()) {
        throw std::runtime_error("failed to parse HTTP status code");
    }

    ActivationHttpResponse response;
    response.status_code = status_code;

    bool is_chunked = false;
    bool has_content_length = false;
    std::size_t content_length = 0;

    std::size_t pos = status_end + 2;
    while (pos < header_end) {
        const std::size_t next_crlf = sv.find("\r\n", pos);
        const std::size_t line_end = (next_crlf == std::string_view::npos || next_crlf > header_end)
                                         ? header_end
                                         : next_crlf;
        const std::string_view line = sv.substr(pos, line_end - pos);
        const std::size_t colon = line.find(':');
        if (colon == std::string_view::npos) {
            pos = line_end + 2;
            continue;
        }
        const std::string_view name = line.substr(0, colon);
        const std::string_view value = trim_http_ows(line.substr(colon + 1));
        response.headers.emplace_back(std::string(name), std::string(value));

        if (ascii_iequals(name, "Transfer-Encoding") && ascii_icontains(value, "chunked")) {
            is_chunked = true;
        } else if (ascii_iequals(name, "Content-Length")) {
            if (!parse_decimal_size(value, content_length)) {
                throw std::runtime_error("invalid Content-Length in HTTP response");
            }
            has_content_length = true;
        }
        pos = line_end + 2;
    }

    const std::string_view raw_body = sv.substr(header_end + 4);
    if (is_chunked) {
        std::size_t bpos = 0;
        while (true) {
            const std::size_t crlf = raw_body.find("\r\n", bpos);
            if (crlf == std::string_view::npos) {
                throw std::runtime_error("truncated chunked HTTP response");
            }
            std::size_t chunk_size = 0;
            if (!parse_chunk_size_line(raw_body.substr(bpos, crlf - bpos), chunk_size)) {
                throw std::runtime_error("invalid chunk size in HTTP response");
            }
            bpos = crlf + 2;
            if (chunk_size == 0) {
                break;
            }
            if (chunk_size > raw_body.size() - bpos ||
                raw_body.size() - bpos - chunk_size < 2 ||
                raw_body[bpos + chunk_size] != '\r' ||
                raw_body[bpos + chunk_size + 1] != '\n') {
                throw std::runtime_error("truncated chunk payload in HTTP response");
            }
            response.body.insert(response.body.end(),
                                 reinterpret_cast<const std::uint8_t*>(raw_body.data() + bpos),
                                 reinterpret_cast<const std::uint8_t*>(raw_body.data() + bpos + chunk_size));
            bpos += chunk_size + 2;
        }
    } else if (has_content_length) {
        if (raw_body.size() < content_length) {
            throw std::runtime_error("HTTP response body shorter than Content-Length");
        }
        response.body.assign(
            reinterpret_cast<const std::uint8_t*>(raw_body.data()),
            reinterpret_cast<const std::uint8_t*>(raw_body.data() + content_length));
    } else {
        response.body.assign(
            reinterpret_cast<const std::uint8_t*>(raw_body.data()),
            reinterpret_cast<const std::uint8_t*>(raw_body.data() + raw_body.size()));
    }

    return response;
}

bool is_redirect_status(int status_code) {
    return status_code == 301 || status_code == 302 || status_code == 303 ||
           status_code == 307 || status_code == 308;
}

std::string resolve_redirect_url(std::string_view base, std::string_view location) {
    const ParsedHttpsUrl parsed_base = parse_https_url(base);
    const std::string_view loc = trim_http_ows(location);
    if (loc.empty()) {
        throw std::runtime_error("empty redirect Location");
    }

    if (loc.starts_with("https://")) {
        return std::string(loc);
    }
    if (loc.starts_with("http://") || loc.find("://") != std::string_view::npos) {
        throw std::runtime_error("non-HTTPS redirect target is forbidden");
    }
    if (loc.starts_with("//")) {
        return "https:" + std::string(loc);
    }
    if (loc.starts_with('/')) {
        return parsed_base.origin + std::string(loc);
    }

    const std::size_t last_slash = parsed_base.target.rfind('/');
    const std::string_view base_dir = (last_slash == std::string_view::npos)
                                          ? std::string_view("/")
                                          : std::string_view(parsed_base.target).substr(0, last_slash + 1);
    return parsed_base.origin + std::string(base_dir) + std::string(loc);
}

ActivationProxyResult execute_activation_https(const ActivationHttpRequest& request,
                                               ActivationRequestKind kind) {
    ActivationProxyResult result;
    try {
        int timeout_ms = request.timeout_millis();
        if (timeout_ms <= 0) {
            timeout_ms = kDefaultTimeoutMs;
        }
        timeout_ms = std::clamp(timeout_ms, kMinTimeoutMs, kMaxTimeoutMs);

        std::string current_url = request.url;
        std::string current_method = request.method.empty() ? std::string("POST") : request.method;
        std::vector<std::pair<std::string, std::string>> current_headers = request.headers;
        std::vector<std::uint8_t> current_body = request.body;
        int redirects = 0;

        while (true) {
            ActivationHttpResponse resp;
            std::string transport_error;
            bool got_response = false;

            for (int attempt = 0; attempt < kMaxTransportAttempts; ++attempt) {
                try {
                    resp = perform_single_https_exchange(
                        current_url, current_method, current_headers, current_body, timeout_ms);
                    got_response = true;
                    break;
                } catch (const std::exception& e) {
                    transport_error = e.what();
                }
            }

            if (!got_response) {
                result.ok = false;
                result.error = transport_error.empty() ? "TLS exchange failed" : transport_error;
                result.final_url = current_url;
                result.redirects = redirects;
                return result;
            }

            std::string location;
            for (const auto& [name, value] : resp.headers) {
                if (ascii_iequals(name, "Location") && !value.empty()) {
                    location = value;
                    break;
                }
            }

            if (is_redirect_status(resp.status_code) && !location.empty()) {
                ++redirects;
                if (redirects > kActivationMaxRedirects) {
                    result.ok = false;
                    result.error = "exceeded maximum redirect count";
                    result.final_url = current_url;
                    result.redirects = redirects;
                    return result;
                }

                std::string next_url = resolve_redirect_url(current_url, location);
                const ParsedHttpsUrl cur_parsed = parse_https_url(current_url);
                const ParsedHttpsUrl next_parsed = parse_https_url(next_url);

                if (resp.status_code == 301 || resp.status_code == 302 || resp.status_code == 303) {
                    current_method = "GET";
                    current_body.clear();
                }

                const bool same_origin = (cur_parsed.origin == next_parsed.origin);
                std::vector<std::pair<std::string, std::string>> filtered_headers;
                filtered_headers.reserve(current_headers.size());
                for (auto& hdr : current_headers) {
                    if (ascii_iequals(hdr.first, "Host")) {
                        continue;
                    }
                    if (!same_origin && (ascii_iequals(hdr.first, "Authorization") ||
                                         ascii_iequals(hdr.first, "Proxy-Authorization") ||
                                         ascii_iequals(hdr.first, "Cookie"))) {
                        continue;
                    }
                    filtered_headers.push_back(std::move(hdr));
                }
                current_headers = std::move(filtered_headers);
                current_url = std::move(next_url);
                continue;
            }

            result.status_code = resp.status_code;
            result.final_url = current_url;
            result.redirects = redirects;

            if (kind == ActivationRequestKind::activation && resp.status_code >= 400) {
                result.ok = false;
                result.error = "activation rejected with status " + std::to_string(resp.status_code);
                return result;
            }

            if (resp.body.empty()) {
                result.ok = false;
                result.error = "activation response body is empty";
                return result;
            }

            result.archived_headers = encode_activation_response_headers(resp.headers);
            result.body = std::move(resp.body);
            result.ok = true;
            return result;
        }
    } catch (const std::exception& e) {
        result.ok = false;
        result.error = e.what();
        return result;
    }
}

}  // namespace aw
