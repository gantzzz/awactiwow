#pragma once

#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace aw::cli {

/// Parsed key=value command received on the local UNIX control socket.
struct ControlCommand {
    std::string name;
    std::map<std::string, std::string> params;
};

[[nodiscard]] ControlCommand parse_control_command(const std::string& line);
[[nodiscard]] bool control_parse_hex(const std::string& text, std::vector<std::uint8_t>& out);
[[nodiscard]] std::string control_hex(std::span<const std::uint8_t> bytes);

/// Line-oriented UNIX domain socket server for out-of-band protocol control and events.
class ControlLink {
public:
    ~ControlLink();

    void open_server(const std::string& explicit_path = {}, const std::string& explicit_group = {});
    void pump();
    std::vector<ControlCommand> take_commands();
    void emit(const std::string& line);
    [[nodiscard]] bool ready() const;
    void close_server();

private:
    int listen_fd_ = -1;
    std::string socket_path_;
    std::vector<int> clients_;
    std::map<int, std::string> pending_;
    std::vector<ControlCommand> commands_;
};

extern ControlLink g_control_link;

}  // namespace aw::cli
