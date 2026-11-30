#include "aw/mac_transport.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; }
}
}  // namespace

int main() {
    const auto report = aw::inspect_mac_transports();
    check(!report.builtin_usable, "built-in controller is not usable");
    check(report.builtin_refusal.find("claim") != std::string::npos ||
              report.builtin_refusal.find("not macOS") != std::string::npos,
          "refusal names the boundary");
    check(report.usb_candidates.size() <= 8, "candidate list is bounded");
    for (const auto& candidate : report.usb_candidates) {
        check(!candidate.registry_path.empty(), "candidate has a registry path and was not opened");
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
