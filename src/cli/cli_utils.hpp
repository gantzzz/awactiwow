#pragma once

#include <sys/types.h>

#include <array>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw::cli {

/// Invoking non-root user identity when running as root under sudo.
struct SudoIds {
    uid_t uid = 0;
    gid_t gid = 0;
};

/// Returns the non-root SUDO_UID/SUDO_GID when effective UID is 0 and SUDO_UID > 0.
[[nodiscard]] std::optional<SudoIds> detect_sudo_ids();

/// Parses hex bytes (allowing spaces, colons, or dashes) up to 4096 characters.
[[nodiscard]] std::optional<std::vector<std::uint8_t>> parse_hex(std::string_view input);

/// Strips non-printable terminal characters from untrusted peer strings.
[[nodiscard]] std::string safe_text(std::string_view text);

/// Formats a 6-byte little-endian wire address as AA:BB:CC:DD:EE:FF.
[[nodiscard]] std::string format_address(std::span<const std::uint8_t, 6> bytes);

/// Parses AA:BB:CC:DD:EE:FF into a 6-byte little-endian wire address.
[[nodiscard]] std::optional<std::array<std::uint8_t, 6>> parse_wire_address(std::string_view text);

/// Parses a signed decimal integer within [low, high].
[[nodiscard]] std::optional<int> parse_int(std::string_view text, int low, int high);

void print_usage(std::ostream& out);
int decode(std::string_view argument);
int scan(int seconds);
int scan_command(int argc, char** argv);
int test_https(std::string_view url);
int show_status();
int show_bond();
int show_transports();
int bond_resume_command(int argc, char** argv);

#if defined(__linux__)
/// Generates a resolvable private address using our stored local IRK.
[[nodiscard]] std::array<std::uint8_t, 6> resolvable_private_address(const std::array<std::uint8_t, 16>& irk);
#endif

}  // namespace aw::cli
