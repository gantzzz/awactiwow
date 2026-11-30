#include "aw/ike_pairing_engine.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; }
}
template <typename F> void rejects(F callback, std::string_view name) {
    try { callback(); check(false, name); } catch (const std::exception&) {}
}
}  // namespace

int main() {
    const std::array<std::uint8_t, 12> setup{1,2,3,4,5,6,7,8,9,10,11,12};
    auto engine = aw::IkePairingEngine::create(setup);
    check(engine->stage() == aw::IkePairingStage::ControlSaInit, "starts at control SA");
    auto initial = engine->start();
    check(!initial.empty(), "control request framed");
    rejects([&] { (void)engine->prepare_pin(); }, "PIN derivation before challenge rejected");
    rejects([&] { (void)engine->receive(std::vector<std::uint8_t>(2049, 1)); }, "oversized chunk rejected");
    auto tampered = initial;
    tampered[4] ^= 1;
    rejects([&] { (void)engine->receive(tampered); }, "foreign SPI rejected");
    check(engine->stage() == aw::IkePairingStage::ControlSaInit, "failed packet leaves stage");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
