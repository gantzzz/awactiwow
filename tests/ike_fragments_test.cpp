#include "aw/ike_fragments.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;
void check(bool ok, std::string_view name) { if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; } }
template <typename Callback> void rejects(Callback callback, std::string_view name) {
    try { callback(); check(false, name); } catch (const std::exception&) {}
}
}  // namespace

int main() {
    aw::IkeFragmentAssembler fragments;
    check(!fragments.push(2, 3, 0, Bytes{3, 4}), "accept out-of-order second");
    check(!fragments.push(1, 3, 34, Bytes{1, 2}), "accept first");
    check(!fragments.push(1, 3, 34, Bytes{1, 2}), "identical duplicate ignored");
    const auto complete = fragments.push(3, 3, 0, Bytes{5});
    check(complete && complete->first_payload == 34 && complete->plaintext == Bytes({1, 2, 3, 4, 5}), "correct ordering");
    const auto whole = fragments.push(0, 0, 41, Bytes{7});
    check(whole && whole->first_payload == 41 && whole->plaintext == Bytes{7}, "unfragmented packet");
    check(!fragments.push(1, 2, 34, Bytes{1}), "start new fragmented assembly");
    rejects([&] { (void)fragments.push(1, 2, 34, Bytes{2}); }, "conflicting retransmission");
    check(fragments.poisoned(), "conflict poisons assembly");
    rejects([&] { (void)fragments.push(2, 2, 0, Bytes{3}); }, "poison blocks continuation");
    fragments.reset();
    rejects([&] { (void)fragments.push(0, 1, 0, Bytes{}); }, "fragment 0 rejected");
    fragments.reset();
    rejects([&] { (void)fragments.push(1, 17, 1, Bytes{}); }, "fragment count bounded");
    fragments.reset();
    rejects([&] { (void)fragments.push(2, 2, 41, Bytes{}); }, "nonfirst inner type rejected");
    fragments.reset();
    check(!fragments.push(1, 2, 34, Bytes(8193, 1)), "large first part");
    rejects([&] { (void)fragments.push(2, 2, 0, Bytes(8192, 2)); }, "total size bounded");
    fragments.reset();
    check(!fragments.push(1, 2, 34, Bytes{1}), "fragmented state");
    rejects([&] { (void)fragments.push(0, 0, 1, Bytes{}); }, "mixed modes rejected");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
