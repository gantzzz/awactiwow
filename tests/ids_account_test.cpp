#include "aw/bplist.hpp"
#include "aw/ids_account.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

void check(bool condition, const char* message) {
    if (!condition) {
        std::fputs(message, stderr);
        std::exit(1);
    }
}

template <typename Fn>
bool throws_argument(Fn&& fn) {
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}

aw::BplistValue integer(std::int64_t value) { return aw::BplistValue::make_integer(value); }

aw::BplistValue dictionary(aw::BplistValue::Entry entry) {
    return aw::BplistValue::make_dictionary({std::move(entry)});
}

const aw::BplistValue& dict_value(const aw::BplistValue& dictionary, const std::string& key) {
    check(dictionary.type == aw::BplistValue::Type::dictionary, "expected a dictionary");
    for (const auto& item : dictionary.dictionary) {
        if (item.key == key) return item.value;
    }
    check(false, "missing dictionary key");
    throw std::invalid_argument("missing dictionary key");
}

}  // namespace

void test_sps_receipt() {
    const std::string correlation = "00112233-4455-6677-8899-aabbccddeeff";
    const std::string udid = "00008020-0011223344556677";
    aw::BplistValue sync = aw::BplistValue::make_dictionary({
        {"command", integer(5)},
        {"sps-device-udid", aw::BplistValue::make_string(udid)},
        {"sps-phone-numbers", aw::BplistValue::make_array({})},
    });
    aw::BplistValue request = aw::BplistValue::make_dictionary({
        {"command", integer(15)},
        {"unique-id", aw::BplistValue::make_string(correlation)},
        {"sync-payload", std::move(sync)},
    });
    const auto encoded = aw::encode_bplist(request);

    std::vector<std::vector<std::uint8_t>> persisted;
    const auto reply = aw::ids_remote_account_accept(encoded, [&](const aw::SpsCompanionInfo& info) {
        persisted.push_back(info.serialize());
    });
    check(reply.has_value() && persisted.size() == 1, "a persisted receipt is acknowledged positively");
    const auto parsed = aw::SpsCompanionInfo::parse(persisted.at(0));
    check(parsed.summary().find("phoneNumberCount=0") != std::string::npos, "the persisted receipt round-trips");
    check(parsed.udid == udid, "the persisted udid round-trips");
    const auto payload = aw::decode_bplist(reply->payload);
    check(dict_value(payload, "success").boolean == true, "the sync reply reports success");
    check(reply->summary.find("receipt acknowledged") != std::string::npos &&
              reply->summary.find(udid) == std::string::npos,
          "the summary never leaks the udid");
    bool propagated = false;
    try {
        (void)aw::ids_remote_account_accept(encoded, [](const aw::SpsCompanionInfo&) {
            throw std::runtime_error("simulated storage failure");
        });
    } catch (const std::runtime_error&) {
        propagated = true;
    }
    check(propagated, "a failing receiver propagates and cannot claim success");
    const auto without_receiver = aw::ids_remote_account_accept(encoded);
    check(without_receiver.has_value() &&
              dict_value(aw::decode_bplist(without_receiver->payload), "success").boolean == false,
          "without a receiver the same RPC cannot claim success");
}

void test_fetch() {
    const std::string correlation = "00112233-4455-6677-8899-aabbccddeeff";
    const std::vector<std::string> services = {"com.apple.madrid", "com.apple.ess",
                                               "com.apple.private.alloy.fixture", "com.apple.private.alloy.test"};
    aw::BplistValue service_list = aw::BplistValue::make_array({});
    for (const auto& service : services) service_list.array.push_back(aw::BplistValue::make_string(service));
    aw::BplistValue request = aw::BplistValue::make_dictionary({
        {"command", integer(17)},
        {"unique-id", aw::BplistValue::make_string(correlation)},
        {"serviceTypes", std::move(service_list)},
    });
    const auto reply = aw::ids_remote_account_accept(aw::encode_bplist(request));
    check(reply.has_value() && reply->command == 18, "a fetch request replies with command 18");
    const auto payload = aw::decode_bplist(reply->payload);
    check(dict_value(payload, "unique-id").string == correlation, "the fetch reply carries the correlation");
    bool has_success = false;
    for (const auto& entry : payload.dictionary) has_success |= entry.key == "success";
    check(!has_success, "the fetch reply invents no success flag");
    const auto& account_map = dict_value(payload, "accountMap");
    check(account_map.dictionary.size() == services.size(), "the account map covers every requested service");
    for (const auto& entry : account_map.dictionary) {
        check(entry.value.type == aw::BplistValue::Type::array && entry.value.array.empty(),
              "each account entry is an empty array");
    }
    check(reply->payload == aw::encode_bplist(payload), "the fetch reply is deterministic");
}

void test_rejections() {
    const std::string correlation = "00112233-4455-6677-8899-aabbccddeeff";
    for (const std::int64_t command : {11, 12, 16, 18, 99}) {
        aw::BplistValue request = aw::BplistValue::make_dictionary({
            {"command", integer(command)},
        });
        check(!aw::ids_remote_account_accept(aw::encode_bplist(request)).has_value(),
              "unrelated commands generate no fabricated reply");
    }
    const auto service_request = [&](aw::BplistValue services) {
        return aw::ids_remote_account_accept(aw::encode_bplist(aw::BplistValue::make_dictionary({
            {"command", integer(17)},
            {"unique-id", aw::BplistValue::make_string(correlation)},
            {"serviceTypes", std::move(services)},
        })));
    };
    check(throws_argument([&] { (void)service_request(aw::BplistValue::make_string("not-an-array")); }),
          "a non-array service list fails closed");
    check(throws_argument([&] { (void)service_request(aw::BplistValue::make_array({integer(17)})); }),
          "a non-string service topic fails closed");
    check(throws_argument([&] { (void)service_request(aw::BplistValue::make_array({aw::BplistValue::make_string("invalid topic")})); }),
          "an invalid service topic fails closed");
    aw::BplistValue oversized = aw::BplistValue::make_array({});
    for (int index = 0; index < 65; ++index) oversized.array.push_back(aw::BplistValue::make_string("com.apple.madrid"));
    check(throws_argument([&] { (void)service_request(std::move(oversized)); }), "an oversized service list fails closed");

    check(throws_argument([&] {
        (void)aw::ids_remote_account_accept(aw::encode_bplist(aw::BplistValue::make_dictionary({
            {"command", integer(17)},
            {"unique-id", aw::BplistValue::make_string("1-2-3-4-5")},
            {"serviceTypes", aw::BplistValue::make_array({})},
        })));
    }), "a non-canonical correlation fails closed");
    check(throws_argument([&] {
        (void)aw::ids_remote_account_accept(std::vector<std::uint8_t>(32 * 1024 + 1));
    }), "an oversized request fails closed");
    check(throws_argument([&] {
        (void)aw::ids_remote_account_accept(aw::encode_bplist(aw::BplistValue::make_dictionary({
            {"command", integer(15)},
            {"unique-id", aw::BplistValue::make_string(correlation)},
        })));
    }), "a sync without a payload fails closed");

    // Unsupported sync operations never invent successful provisioning.
    aw::BplistValue request = aw::BplistValue::make_dictionary({
        {"command", integer(15)},
        {"unique-id", aw::BplistValue::make_string(correlation)},
        {"sync-payload", dictionary({"command", integer(1)})},
    });
    const auto reply = aw::ids_remote_account_accept(aw::encode_bplist(request));
    check(reply.has_value() && dict_value(aw::decode_bplist(reply->payload), "success").boolean == false,
          "an unsupported sync reports success=false");
    check(reply->summary.find("unsupported") != std::string::npos, "the unsupported sync says so");
}

int main() {
    test_sps_receipt();
    test_fetch();
    test_rejections();
    std::puts("ids account ok");
    return 0;
}
