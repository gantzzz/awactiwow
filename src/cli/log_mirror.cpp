#include "cli/log_mirror.hpp"

#include "cli/cli_utils.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <iostream>

namespace aw::cli {
namespace {

bool set_cloexec(int fd) {
    const int flags = ::fcntl(fd, F_GETFD, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

bool create_cloexec_pipe(int fds[2]) {
    if (::pipe(fds) != 0) return false;
    if (!set_cloexec(fds[0]) || !set_cloexec(fds[1])) {
        ::close(fds[0]);
        ::close(fds[1]);
        fds[0] = -1;
        fds[1] = -1;
        return false;
    }
    return true;
}

void write_all_best_effort(int fd, const char* data, std::size_t size) {
    if (fd < 0) return;
    std::size_t written = 0;
    while (written < size) {
        const ssize_t rc = ::write(fd, data + written, size - written);
        if (rc > 0) {
            written += static_cast<std::size_t>(rc);
            continue;
        }
        if (rc < 0 && errno == EINTR) continue;
        break;
    }
}

void close_if_open(int& fd) {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

}  // namespace

LogMirror::~LogMirror() {
    stop();
}

bool LogMirror::start(const std::string& path) {
    stop();

    if (path.empty()) {
        std::cerr << "Could not open the requested log file securely: empty path.\n";
        return false;
    }

    const int log_fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (log_fd < 0) {
        std::cerr << "Could not open the requested log file securely: " << std::strerror(errno) << ".\n";
        return false;
    }
    if (const auto sudo_ids = detect_sudo_ids()) {
        if (::fchown(log_fd, sudo_ids->uid, sudo_ids->gid) != 0) {
            std::cerr << "Could not set ownership on log file: " << std::strerror(errno) << ".\n";
            ::close(log_fd);
            return false;
        }
    }
    if (::fchmod(log_fd, 0600) != 0) {
        std::cerr << "Could not set permissions on log file: " << std::strerror(errno) << ".\n";
        ::close(log_fd);
        return false;
    }

    const int saved_stdout = ::fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 0);
    const int saved_stderr = ::fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 0);
    if (saved_stdout < 0 || saved_stderr < 0) {
        std::cerr << "Could not duplicate stdout/stderr for log mirroring: " << std::strerror(errno) << ".\n";
        if (saved_stdout >= 0) ::close(saved_stdout);
        if (saved_stderr >= 0) ::close(saved_stderr);
        ::close(log_fd);
        return false;
    }

    int stdout_pipe[2]{-1, -1};
    int stderr_pipe[2]{-1, -1};
    if (!create_cloexec_pipe(stdout_pipe) || !create_cloexec_pipe(stderr_pipe)) {
        std::cerr << "Could not create pipes for log mirroring: " << std::strerror(errno) << ".\n";
        if (stdout_pipe[0] >= 0) ::close(stdout_pipe[0]);
        if (stdout_pipe[1] >= 0) ::close(stdout_pipe[1]);
        if (stderr_pipe[0] >= 0) ::close(stderr_pipe[0]);
        if (stderr_pipe[1] >= 0) ::close(stderr_pipe[1]);
        ::close(saved_stdout);
        ::close(saved_stderr);
        ::close(log_fd);
        return false;
    }

    std::cout.flush();
    std::cerr.flush();
    std::fflush(nullptr);

    if (::dup2(stdout_pipe[1], STDOUT_FILENO) < 0 || ::dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
        const int err = errno;
        ::dup2(saved_stdout, STDOUT_FILENO);
        ::dup2(saved_stderr, STDERR_FILENO);
        ::close(stdout_pipe[0]);
        ::close(stdout_pipe[1]);
        ::close(stderr_pipe[0]);
        ::close(stderr_pipe[1]);
        ::close(saved_stdout);
        ::close(saved_stderr);
        ::close(log_fd);
        std::cerr << "Could not redirect stdout/stderr for log mirroring: " << std::strerror(err) << ".\n";
        return false;
    }
    ::close(stdout_pipe[1]);
    ::close(stderr_pipe[1]);

    std::setvbuf(stdout, nullptr, _IOLBF, 0);

    log_fd_ = log_fd;
    saved_stdout_ = saved_stdout;
    saved_stderr_ = saved_stderr;
    stdout_read_fd_ = stdout_pipe[0];
    stderr_read_fd_ = stderr_pipe[0];
    active_ = true;

    tee_thread_ = std::thread([this]() { run_tee(); });
    return true;
}

void LogMirror::run_tee() {
    std::array<struct pollfd, 2> fds{{
        {stdout_read_fd_, POLLIN, 0},
        {stderr_read_fd_, POLLIN, 0},
    }};
    const std::array<int, 2> targets{saved_stdout_, saved_stderr_};
    std::array<bool, 2> open{stdout_read_fd_ >= 0, stderr_read_fd_ >= 0};
    char buffer[8192];

    while (open[0] || open[1]) {
        fds[0].fd = open[0] ? stdout_read_fd_ : -1;
        fds[0].revents = 0;
        fds[1].fd = open[1] ? stderr_read_fd_ : -1;
        fds[1].revents = 0;

        const int ready = ::poll(fds.data(), fds.size(), -1);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (std::size_t index = 0; index < fds.size(); ++index) {
            if (!open[index]) continue;
            if ((fds[index].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) continue;
            for (;;) {
                const ssize_t got = ::read(fds[index].fd, buffer, sizeof(buffer));
                if (got > 0) {
                    const auto count = static_cast<std::size_t>(got);
                    write_all_best_effort(targets[index], buffer, count);
                    write_all_best_effort(log_fd_, buffer, count);
                    // Only loop if more data might be immediately available? No:
                    // read() on a blocking pipe would block if drained; return to poll().
                    break;
                }
                if (got == 0) {
                    open[index] = false;
                    break;
                }
                if (errno == EINTR) continue;
                open[index] = false;
                break;
            }
        }
    }
}

void LogMirror::stop() {
    if (!active_) return;

    std::cout.flush();
    std::cerr.flush();
    std::fflush(nullptr);

    if (saved_stdout_ >= 0) ::dup2(saved_stdout_, STDOUT_FILENO);
    if (saved_stderr_ >= 0) ::dup2(saved_stderr_, STDERR_FILENO);

    if (tee_thread_.joinable()) {
        tee_thread_.join();
    }

    close_if_open(stdout_read_fd_);
    close_if_open(stderr_read_fd_);
    close_if_open(saved_stdout_);
    close_if_open(saved_stderr_);
    close_if_open(log_fd_);
    active_ = false;
}

}  // namespace aw::cli
