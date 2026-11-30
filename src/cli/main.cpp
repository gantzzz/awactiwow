#include "cli/cli_utils.hpp"
#include "cli/control_link.hpp"
#include "cli/log_mirror.hpp"

#if defined(__linux__)
#include "cli/linux_hci_helpers.hpp"
#endif

#include <iostream>
#include <string>
#include <string_view>

int main(int argc, char** argv) {
    bool log_requested = false;
    std::string log_path;
    std::string control_path;
    std::string control_group;
    int write_index = 1;
    for (int read_index = 1; read_index < argc; ++read_index) {
        const std::string_view arg = argv[read_index];
        if (arg == "--control-socket" || arg == "--control-socket-group" || arg == "--log-file") {
            if (read_index + 1 >= argc) {
                std::cerr << "Missing argument for " << arg << ".\n";
                aw::cli::print_usage(std::cerr);
                return 2;
            }
            const std::string value = argv[++read_index];
            if (arg == "--control-socket") {
                control_path = value;
            } else if (arg == "--control-socket-group") {
                control_group = value;
            } else {
                log_requested = true;
                log_path = value;
            }
        } else {
            argv[write_index++] = argv[read_index];
        }
    }
    argc = write_index;

    aw::cli::LogMirror log_mirror;
    if (log_requested && !log_mirror.start(log_path)) {
        return 1;
    }

    struct ControlLinkCleanup {
        ~ControlLinkCleanup() { aw::cli::g_control_link.close_server(); }
    } control_link_cleanup;

    if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
        aw::cli::print_usage(std::cout);
        return 0;
    }
    const std::string_view command = argv[1];
    if (command == "status" && argc == 2) return aw::cli::show_status();
    if (command == "transports" && argc == 2) return aw::cli::show_transports();
    if (command == "decode-fe25" && argc == 3) return aw::cli::decode(argv[2]);
    if (command == "test-https" && argc == 3) return aw::cli::test_https(argv[2]);
    if (command == "scan") return aw::cli::scan_command(argc, argv);
    if (command == "bond-info" && argc == 2) return aw::cli::show_bond();
    if (command == "resume") {
        aw::cli::g_control_link.open_server(control_path, control_group);
        return aw::cli::bond_resume_command(argc, argv);
    }
#if defined(__linux__)
    if (command == "leconnect") return aw::cli::leconnect_command(argc, argv);
    if (command == "btcl") return aw::cli::btcl_command(argc, argv);
    if (command == "control") {
        aw::cli::g_control_link.open_server(control_path, control_group);
        return aw::cli::control_command(argc, argv);
    }
#endif
    aw::cli::print_usage(std::cerr);
    return 2;
}
