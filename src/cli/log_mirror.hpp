#pragma once

#include <string>
#include <thread>

namespace aw::cli {

/// RAII tee that mirrors stdout and stderr to a private log file while preserving terminal output.
class LogMirror {
public:
    LogMirror() = default;
    ~LogMirror();

    LogMirror(const LogMirror&) = delete;
    LogMirror& operator=(const LogMirror&) = delete;
    LogMirror(LogMirror&&) = delete;
    LogMirror& operator=(LogMirror&&) = delete;

    [[nodiscard]] bool start(const std::string& path);
    void stop();

private:
    void run_tee();

    bool active_ = false;
    int log_fd_ = -1;
    int saved_stdout_ = -1;
    int saved_stderr_ = -1;
    int stdout_read_fd_ = -1;
    int stderr_read_fd_ = -1;
    std::thread tee_thread_;
};

}  // namespace aw::cli
