#include "aw/acl.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;

void check(bool ok, std::string_view label) {
    if (!ok) {
        ++failures;
        std::cerr << "FAIL: " << label << '\n';
    }
}

Bytes wire(std::uint16_t handle, std::uint8_t pb, std::uint8_t bc, Bytes payload) {
    return aw::encode_acl_h4(handle, pb, bc, payload);
}

}  // namespace

int main() {
    const std::uint16_t handle = 0x0abc;
    const Bytes l2cap_complete{0x04, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44};
    const auto encoded = wire(handle, 0x02, 0x00, l2cap_complete);
    check(encoded == Bytes({0x02, 0xbc, 0x2a, 0x08, 0x00, 0x04, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44}), "golden ACL wire");

    const auto decoded = aw::decode_acl_h4(encoded);
    check(decoded.has_value(), "decode valid ACL");
    if (decoded) {
        check(decoded->handle == handle, "decoded handle");
        check(decoded->pb_flag == 0x02, "decoded pb");
        check(decoded->bc_flag == 0x00, "decoded bc");
        check(decoded->payload == l2cap_complete, "decoded payload");
    }

    check(!aw::decode_acl_h4(Bytes{}), "empty rejected");
    check(!aw::decode_acl_h4(Bytes{0x01, 0x00, 0x00, 0x00, 0x00}), "wrong h4 type rejected");
    check(!aw::decode_acl_h4(Bytes{0x02, 0x00, 0x00, 0x00}), "truncated header rejected");
    check(!aw::decode_acl_h4(Bytes{0x02, 0x00, 0x00, 0x01, 0x00}), "payload length mismatch rejected");

    bool threw = false;
    try {
        (void)aw::encode_acl_h4(0x1000, 0x02, 0x00, l2cap_complete);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "handle overflow rejected");
    threw = false;
    try { (void)aw::encode_acl_h4(0x0f00, 0, 0, Bytes{}); } catch (const std::invalid_argument&) { threw = true; }
    check(threw, "reserved handle rejected");

    threw = false;
    try {
        (void)aw::encode_acl_h4(handle, 0x04, 0x00, l2cap_complete);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "pb overflow rejected");

    threw = false;
    try {
        (void)aw::encode_acl_h4(handle, 0x02, 0x00, Bytes(aw::kAclMaxL2capPdu + 1, 0));
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "oversized payload rejected");

    // Roundtrip with fragmentation at different MTUs.
    for (const std::size_t mtu : {std::size_t{4}, std::size_t{5}, std::size_t{20}}) {
        aw::AclL2capReassembler reasm(handle);
        Bytes full{0x06, 0x00, 0x40, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
        auto packets = aw::fragment_l2cap_h4(handle, 0x0040, Bytes(full.begin() + 4, full.end()), mtu, true);
        std::optional<Bytes> out;
        for (std::size_t i = 0; i < packets.size(); ++i) {
            auto parsed = aw::decode_acl_h4(packets[i]);
            check(parsed && parsed->pb_flag == (i == 0 ? 0 : 1), "LE nonflushable first, subsequent continuation");
            check(parsed && parsed->payload.size() <= mtu, "packet within MTU");
            out = reasm.accept(packets[i]);
        }
        check(out.has_value() && *out == full, "fragmented roundtrip");
    }

    {
        const auto max_payload = Bytes(65535, 0xa5);
        const auto packets = aw::fragment_l2cap_h4(handle, 0x40, max_payload, 65530, true);
        aw::AclL2capReassembler reasm(handle);
        std::optional<Bytes> out;
        for (const auto& packet : packets) out = reasm.accept(packet);
        check(out && out->size() == 65539 && (*out)[0] == 0xff && (*out)[1] == 0xff, "maximum L2CAP payload plus basic header");
        check(!aw::decode_acl_h4(Bytes{0x02, 0xbc, 0x4a, 0, 0}), "broadcast ACL rejected");
        bool rejected = false;
        try { (void)aw::fragment_l2cap_h4(handle, 0x40, Bytes{}, 3, true); } catch (const std::invalid_argument&) { rejected = true; }
        check(rejected, "MTU less than basic header rejected");
    }

    // Zero-length L2CAP payload is valid.
    aw::AclL2capReassembler zero_reasm(handle);
    const auto zero = wire(handle, 0x02, 0x00, Bytes{0x00, 0x00, 0x40, 0x00});
    const auto zero_out = zero_reasm.accept(zero);
    check(zero_out && zero_out->size() == 4, "zero-length pdu accepted");

    // Continuation without start poisons the stream.
    aw::AclL2capReassembler bad_order(handle);
    const auto cont = wire(handle, 0x01, 0x00, Bytes{0x11, 0x22});
    check(!bad_order.accept(cont), "continuation without start rejected");
    check(bad_order.poisoned(), "continuation poisons stream");
    check(!bad_order.accept(zero), "poisoned stream stays closed");
    bad_order.reset();
    check(!bad_order.poisoned() && !bad_order.has_partial(), "reset clears state");

    // Wrong handle fails closed and wipes partial data.
    aw::AclL2capReassembler wrong_handle(handle);
    const auto start = wire(handle, 0x02, 0x00, Bytes{0x05, 0x00, 0x41, 0x42});
    check(!wrong_handle.accept(start), "incomplete start withheld");
    check(wrong_handle.has_partial(), "partial retained before error");
    const auto wrong = wire(handle + 1, 0x01, 0x00, Bytes{0x43, 0x44});
    check(!wrong_handle.accept(wrong), "wrong handle rejected");
    check(wrong_handle.poisoned(), "wrong handle poisons");
    check(!wrong_handle.has_partial(), "partial cleared after poison");

    // Length mismatch and truncated fragments.
    aw::AclL2capReassembler length_reasm(handle);
    const auto bad_start = wire(handle, 0x02, 0x00, Bytes{0x05, 0x00, 0x41, 0x42, 0x43});
    check(!length_reasm.accept(bad_start), "short fragmented start withheld");
    check(length_reasm.has_partial(), "short start buffered");
    const auto bad_cont = wire(handle, 0x01, 0x00, Bytes{0x44, 0x45, 0x46, 0x47, 0x48, 0x49});
    check(!length_reasm.accept(bad_cont), "overlong continuation rejected");
    check(length_reasm.poisoned(), "overlong continuation poisons");

    // Full packet can be accepted directly with start PB.
    aw::AclL2capReassembler direct(handle);
    check(direct.accept(encoded) == l2cap_complete, "direct full packet accepted");

    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "ACL tests passed\n";
    return EXIT_SUCCESS;
}
