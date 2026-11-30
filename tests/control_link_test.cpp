#include "cli/control_link.hpp"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>

namespace {

int failures = 0;

void check(bool condition, const char* label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << "\n";
        ++failures;
    }
}

}  // namespace

int main() {
    // 1. ControlLink must refuse to bind directly in a shared/sticky directory (/tmp)
    //    and must never alter its directory permissions.
    {
        struct stat before {};
        check(::lstat("/tmp", &before) == 0, "lstat /tmp succeeds");
        const std::string bad_path = "/tmp/aw-ctl-shared-refuse-" + std::to_string(::getpid()) + ".sock";
        ::unlink(bad_path.c_str());

        aw::cli::ControlLink ctl;
        ctl.open_server(bad_path);
        struct stat bad_sock {};
        check(::lstat(bad_path.c_str(), &bad_sock) != 0, "socket is not created directly in /tmp");

        struct stat after {};
        check(::lstat("/tmp", &after) == 0 && (after.st_mode & 07777) == (before.st_mode & 07777),
              "/tmp permissions remain untouched");
        ::unlink(bad_path.c_str());
    }

    // 2. ControlLink inside a private directory creates a 0600 socket, accepts clients,
    //    exchanges commands/events, and unlinks the socket on close.
    {
        const std::filesystem::path dir =
            std::filesystem::temp_directory_path() / ("aw-ctl-test-" + std::to_string(::getpid()));
        std::filesystem::remove_all(dir);
        const std::string sock_path = (dir / "ctl.sock").string();

        aw::cli::ControlLink ctl;
        ctl.open_server(sock_path);

        struct stat st {};
        check(::lstat(sock_path.c_str(), &st) == 0, "private socket created");
        check(S_ISSOCK(st.st_mode), "path is a UNIX domain socket");
        check((st.st_mode & 0777) == 0600, "private socket has mode 0600");

        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        check(fd >= 0, "client socket created");
        if (fd >= 0) {
            sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
            check(::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0,
                  "client connects to ControlLink");

            const char* cmd = "cmd=status\n";
            check(::write(fd, cmd, std::strlen(cmd)) == static_cast<ssize_t>(std::strlen(cmd)),
                  "client sends cmd=status");
            ctl.pump();
            ctl.pump();
            check(ctl.ready(), "ControlLink reports client ready after pump");
            const auto cmds = ctl.take_commands();
            check(cmds.size() == 1 && cmds[0].name == "status", "ControlLink parses cmd=status");

            ctl.emit("ev=status ok=1");
            char buf[64]{};
            const ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
            check(n > 0 && std::string(buf, static_cast<std::size_t>(n)).find("ev=status ok=1") != std::string::npos,
                  "client receives emitted event");
            ::close(fd);
        }

        ctl.close_server();
        check(::lstat(sock_path.c_str(), &st) != 0, "socket is unlinked on close_server");
        std::filesystem::remove_all(dir);
    }

    if (failures != 0) {
        return 1;
    }
    std::cout << "control link ok\n";
    return 0;
}
