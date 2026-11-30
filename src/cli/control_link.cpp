#include "cli/control_link.hpp"

#include "cli/cli_utils.hpp"

#include <fcntl.h>
#include <grp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <iostream>

namespace aw::cli {

ControlLink g_control_link;

ControlCommand parse_control_command(const std::string& line) {
    ControlCommand command;
    std::size_t start = 0;
    while (start < line.size()) {
        std::size_t end = line.find(' ', start);
        if (end == std::string::npos) end = line.size();
        const std::string token = line.substr(start, end - start);
        const auto equals = token.find('=');
        if (equals != std::string::npos) {
            const std::string key = token.substr(0, equals);
            const std::string value = token.substr(equals + 1);
            if (command.name.empty() && key == "cmd") {
                command.name = value;
            } else {
                command.params[key] = value;
            }
        }
        start = end + 1;
    }
    return command;
}

bool control_parse_hex(const std::string& text, std::vector<std::uint8_t>& out) {
    if (text.empty()) return true;
    if (text.size() % 2 != 0) return false;
    out.clear();
    for (std::size_t index = 0; index < text.size(); index += 2) {
        unsigned value = 0;
        const auto [ptr, error] = std::from_chars(text.data() + index, text.data() + index + 2, value, 16);
        if (error != std::errc() || ptr != text.data() + index + 2 || value > 0xffU) return false;
        out.push_back(static_cast<std::uint8_t>(value));
    }
    return true;
}

std::string control_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        text.push_back(digits[byte >> 4U]);
        text.push_back(digits[byte & 0x0fU]);
    }
    return text;
}

ControlLink::~ControlLink() {
    close_server();
}

void ControlLink::open_server(const std::string& explicit_path, const std::string& explicit_group) {
    close_server();

    const uid_t euid = ::geteuid();
    const auto sudo_ids = detect_sudo_ids();

    const char* override_group = std::getenv("AW_CTL_GROUP");
    std::string control_group;
    if (!explicit_group.empty()) {
        control_group = explicit_group;
    } else if (override_group != nullptr && *override_group != '\0') {
        control_group = override_group;
    }

    const char* override_path = std::getenv("AW_CTL_SOCKET");
    std::string path;
    bool using_default_sudo_dir = false;
    if (!explicit_path.empty()) {
        path = explicit_path;
    } else if (override_path != nullptr) {
        path = override_path;
        if (path.empty()) return;
    } else {
        const char* runtime = std::getenv("XDG_RUNTIME_DIR");
        if (runtime != nullptr && *runtime != '\0') {
            path = std::string(runtime) + "/awactiwow/ctl.sock";
        } else if (sudo_ids) {
            path = "/tmp/awactiwow-" + std::to_string(static_cast<unsigned long long>(sudo_ids->uid)) + "/ctl.sock";
            using_default_sudo_dir = true;
        } else {
            path = "/tmp/awactiwow-" + std::to_string(static_cast<unsigned long long>(euid)) + "/ctl.sock";
        }
    }

    const auto slash = path.find_last_of('/');
    if (slash == std::string::npos || slash == 0) {
        std::cerr << "CONTROL LINK: invalid socket path '" << path << "'.\n";
        return;
    }
    sockaddr_un probe_addr{};
    if (path.size() + 1 > sizeof(probe_addr.sun_path)) {
        std::cerr << "CONTROL LINK: socket path '" << path << "' exceeds sun_path limit.\n";
        return;
    }

    const std::string directory = path.substr(0, slash);
    bool created_dir = false;
    if (::mkdir(directory.c_str(), 0700) == 0) {
        created_dir = true;
    } else if (errno != EEXIST) {
        std::cerr << "CONTROL LINK: cannot create directory '" << directory << "': " << std::strerror(errno) << ".\n";
        return;
    }

    // When sudo creates the default per-user /tmp directory on behalf of the
    // invoking user, grant it to that user so non-root sidecar tools can connect.
    if (created_dir && using_default_sudo_dir && sudo_ids && control_group.empty()) {
        if (::lchown(directory.c_str(), sudo_ids->uid, sudo_ids->gid) != 0) {
            std::cerr << "CONTROL LINK: cannot chown directory '" << directory << "': " << std::strerror(errno)
                      << ".\n";
            return;
        }
    }

    struct stat directory_stat{};
    if (::lstat(directory.c_str(), &directory_stat) != 0) {
        std::cerr << "CONTROL LINK: lstat failed for '" << directory << "': " << std::strerror(errno) << ".\n";
        return;
    }
    if (!S_ISDIR(directory_stat.st_mode)) {
        std::cerr << "CONTROL LINK: '" << directory << "' is not a real directory.\n";
        return;
    }
    const bool dir_is_world_writable_or_sticky =
        (directory_stat.st_mode & (S_IWOTH | S_ISVTX)) != 0;
    if (!created_dir && dir_is_world_writable_or_sticky) {
        std::cerr << "CONTROL LINK: refusing shared/world-writable directory '" << directory
                  << "'; place the socket inside a private subdirectory (e.g. /tmp/awactiwow-<uid>/ctl.sock).\n";
        return;
    }
    const bool dir_owner_ok =
        (directory_stat.st_uid == euid) || (sudo_ids && directory_stat.st_uid == sudo_ids->uid);
    if (!dir_owner_ok) {
        std::cerr << "CONTROL LINK: directory '" << directory << "' has unexpected owner uid "
                  << static_cast<unsigned long long>(directory_stat.st_uid) << ".\n";
        return;
    }
    if (control_group.empty()) {
        if ((directory_stat.st_mode & 0077) != 0 && ::chmod(directory.c_str(), 0700) != 0) {
            std::cerr << "CONTROL LINK: cannot tighten permissions on '" << directory
                      << "': " << std::strerror(errno) << ".\n";
            return;
        }
    } else if ((directory_stat.st_mode & S_IWOTH) != 0) {
        std::cerr << "CONTROL LINK: refusing world-writable directory '" << directory << "'.\n";
        return;
    }

    struct stat socket_stat{};
    if (::lstat(path.c_str(), &socket_stat) == 0) {
        if (!S_ISSOCK(socket_stat.st_mode)) {
            std::cerr << "CONTROL LINK: existing path '" << path << "' is not a socket.\n";
            return;
        }
        const bool sock_owner_ok =
            (socket_stat.st_uid == euid) || (sudo_ids && socket_stat.st_uid == sudo_ids->uid);
        if (!sock_owner_ok) {
            std::cerr << "CONTROL LINK: existing socket '" << path << "' has unexpected owner uid "
                      << static_cast<unsigned long long>(socket_stat.st_uid) << ".\n";
            return;
        }
        const int probe = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (probe < 0) {
            std::cerr << "CONTROL LINK: probe socket() failed: " << std::strerror(errno) << ".\n";
            return;
        }
        sockaddr_un existing{};
        existing.sun_family = AF_UNIX;
        std::memcpy(existing.sun_path, path.c_str(), path.size() + 1);
        const int connected = ::connect(probe, reinterpret_cast<sockaddr*>(&existing), sizeof(existing));
        const int probe_error = errno;
        ::close(probe);
        if (connected == 0) {
            std::cerr << "CONTROL LINK: another listener is already active at '" << path << "'.\n";
            return;
        }
        if (probe_error != ECONNREFUSED && probe_error != ENOENT) {
            std::cerr << "CONTROL LINK: probe connect to '" << path << "' failed: " << std::strerror(probe_error)
                      << ".\n";
            return;
        }
        if (::unlink(path.c_str()) != 0) {
            std::cerr << "CONTROL LINK: cannot unlink stale socket '" << path << "': " << std::strerror(errno)
                      << ".\n";
            return;
        }
    } else if (errno != ENOENT) {
        std::cerr << "CONTROL LINK: lstat failed for '" << path << "': " << std::strerror(errno) << ".\n";
        return;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "CONTROL LINK: socket() failed: " << std::strerror(errno) << ".\n";
        return;
    }
    const int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    const mode_t previous_umask = ::umask(0177);
    const int bind_rc = ::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    const int bind_err = errno;
    ::umask(previous_umask);
    if (bind_rc != 0) {
        std::cerr << "CONTROL LINK: bind('" << path << "') failed: " << std::strerror(bind_err) << ".\n";
        ::close(fd);
        return;
    }
    if (::listen(fd, 8) != 0) {
        std::cerr << "CONTROL LINK: listen('" << path << "') failed: " << std::strerror(errno) << ".\n";
        ::close(fd);
        ::unlink(path.c_str());
        return;
    }

    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    if (!control_group.empty()) {
        const struct group* gr = ::getgrnam(control_group.c_str());
        if (gr == nullptr) {
            std::cerr << "CONTROL LINK: unknown group '" << control_group << "'.\n";
            ::close(fd);
            ::unlink(path.c_str());
            return;
        }
        if (::chown(path.c_str(), euid, gr->gr_gid) != 0 || ::chmod(path.c_str(), 0660) != 0) {
            std::cerr << "CONTROL LINK: cannot apply group permissions on '" << path
                      << "': " << std::strerror(errno) << ".\n";
            ::close(fd);
            ::unlink(path.c_str());
            return;
        }
        if (euid == 0 &&
            (::chmod(directory.c_str(), 0750) != 0 || ::chown(directory.c_str(), directory_stat.st_uid, gr->gr_gid) != 0)) {
            std::cerr << "CONTROL LINK: cannot apply group permissions on directory '" << directory
                      << "': " << std::strerror(errno) << ".\n";
            ::close(fd);
            ::unlink(path.c_str());
            return;
        }
    } else if (sudo_ids && directory_stat.st_uid == sudo_ids->uid) {
        if (::chown(path.c_str(), sudo_ids->uid, sudo_ids->gid) != 0 || ::chmod(path.c_str(), 0600) != 0) {
            std::cerr << "CONTROL LINK: cannot set sudo owner permissions on '" << path
                      << "': " << std::strerror(errno) << ".\n";
            ::close(fd);
            ::unlink(path.c_str());
            return;
        }
    } else {
        if (::chmod(path.c_str(), 0600) != 0) {
            std::cerr << "CONTROL LINK: chmod(0600) failed on '" << path << "': " << std::strerror(errno) << ".\n";
            ::close(fd);
            ::unlink(path.c_str());
            return;
        }
    }

    listen_fd_ = fd;
    socket_path_ = path;
    std::cerr << "CONTROL LINK: listening on " << path << " (line protocol: cmd=... / ev=...)\n";
}

void ControlLink::pump() {
    if (listen_fd_ < 0) return;
    {
        static bool engaged = false;
        if (!engaged) {
            engaged = true;
            std::cerr << "CONTROL LINK: pump engaged.\n";
        }
    }
    for (;;) {
        const int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) break;
        // accept(2) does not inherit O_NONBLOCK from the listener on Linux;
        // a blocking client fd froze the whole console inside read() when
        // the quiet sidecar capture attached (live 15:27). Force it.
        const int client_fd_flags = ::fcntl(client, F_GETFD, 0);
        if (client_fd_flags >= 0) ::fcntl(client, F_SETFD, client_fd_flags | FD_CLOEXEC);
        const int client_flags = ::fcntl(client, F_GETFL, 0);
        if (client_flags >= 0) ::fcntl(client, F_SETFL, client_flags | O_NONBLOCK);
        clients_.push_back(client);
        std::cerr << "CONTROL LINK: client connected.\n";
    }
    for (auto it = clients_.begin(); it != clients_.end();) {
        char buffer[4096];
        const ssize_t got = ::read(*it, buffer, sizeof(buffer));
        if (got > 0) {
            auto& input = pending_[*it];
            input.append(buffer, static_cast<std::size_t>(got));
            std::size_t start = 0;
            for (;;) {
                const auto newline = input.find('\n', start);
                if (newline == std::string::npos) break;
                commands_.push_back(parse_control_command(input.substr(start, newline - start)));
                start = newline + 1;
            }
            if (start != 0) input.erase(0, start);
            ++it;
        } else if (got == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            ::close(*it);
            pending_.erase(*it);
            it = clients_.erase(it);
        } else {
            ++it;
        }
    }
}

std::vector<ControlCommand> ControlLink::take_commands() {
    std::vector<ControlCommand> taken;
    taken.swap(commands_);
    return taken;
}

void ControlLink::emit(const std::string& line) {
    if (clients_.empty()) return;
    const std::string text = line + "\n";
    for (auto it = clients_.begin(); it != clients_.end();) {
        if (::write(*it, text.data(), text.size()) < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
            errno != EINTR) {
            ::close(*it);
            pending_.erase(*it);
            it = clients_.erase(it);
        } else {
            ++it;
        }
    }
}

bool ControlLink::ready() const {
    return listen_fd_ >= 0 && !clients_.empty();
}

void ControlLink::close_server() {
    for (const int client : clients_) ::close(client);
    clients_.clear();
    pending_.clear();
    commands_.clear();
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (!socket_path_.empty()) {
        ::unlink(socket_path_.c_str());
        socket_path_.clear();
    }
}

}  // namespace aw::cli
