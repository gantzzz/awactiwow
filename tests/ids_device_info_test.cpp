#include "aw/ids_device_info.hpp"

#include <array>
#include <cstdio>
#include <filesystem>
#include <stdexcept>
#include <string>

#include "aw/bplist.hpp"

namespace {

int failures = 0;

void check(bool condition, const char* label) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", label);
        ++failures;
    }
}

const aw::BplistValue* entry(const aw::BplistValue& dictionary, const std::string& key) {
    for (const auto& item : dictionary.dictionary) {
        if (item.key == key) {
            return &item.value;
        }
    }
    return nullptr;
}

aw::BplistValue make_watch_request(const std::string& unique) {
    return aw::BplistValue::make_dictionary({
        {"command", aw::BplistValue::make_integer(11)},
        {"unique-id", aw::BplistValue::make_string(unique)},
    });
}

}  // namespace

int main() {
    const auto path = (std::filesystem::temp_directory_path() / "aw-ids-mp-test.pem").string();
    std::filesystem::remove(path);
    const auto identity = aw::load_or_create_ids_protection_identity(path);
    for (std::size_t index = 0; index < 3; ++index) {
        check(identity.public_identity[index].size() > 200, "identity blob has substance");
        check(!identity.public_identity[index].empty() &&
                  identity.public_identity[index][0] == 0x30,
              "identity starts with a DER sequence");
    }
    const auto reloaded = aw::load_or_create_ids_protection_identity(path);
    check(reloaded.public_identity == identity.public_identity, "identity persists across loads");

    std::array<std::uint8_t, 16> device{};
    for (std::size_t index = 0; index < device.size(); ++index) {
        device[index] = static_cast<std::uint8_t>(0x10 + index);
    }
    aw::IdsDeviceInfoExchange exchange(device, identity);
    const auto begin = exchange.begin();
    check(!begin.empty(), "begin sends a request");
    const auto decoded = aw::decode_bplist(begin);
    const auto* command = entry(decoded, "command");
    const auto* unique = entry(decoded, "unique-id");
    check(command != nullptr && command->type == aw::BplistValue::Type::integer &&
              command->integer == 11,
          "begin is command 11");
    check(unique != nullptr && unique->type == aw::BplistValue::Type::string &&
              unique->string.size() == 36,
          "begin carries a uuid");
    check(exchange.begin().empty(), "begin is sent only once");

    const std::string watch_uuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFF0000";
    const auto reply = exchange.accept(aw::encode_bplist(make_watch_request(watch_uuid)));
    check(reply.has_value(), "request produces a reply");
    if (reply) {
        const auto reply_root = aw::decode_bplist(*reply);
        const auto* reply_command = entry(reply_root, "command");
        const auto* reply_unique = entry(reply_root, "unique-id");
        const auto* identifier = entry(reply_root, "identifier");
        const auto* success = entry(reply_root, "success");
        const auto* key_d = entry(reply_root, "encryption-key");
        const auto* key_a = entry(reply_root, "encryption-class-a-key");
        const auto* key_c = entry(reply_root, "encryption-class-c-key");
        const auto* private_data = entry(reply_root, "private-device-data");
        check(reply_command != nullptr && reply_command->integer == 12, "reply is command 12");
        check(reply_unique != nullptr && reply_unique->string == watch_uuid,
              "reply echoes the correlation");
        check(identifier != nullptr && identifier->string == "10111213-1415-1617-1819-1A1B1C1D1E1F",
              "reply carries the upper-cased local identifier");
        check(key_d != nullptr && key_d->type == aw::BplistValue::Type::data &&
                  key_d->data == identity.public_identity[2],
              "D key rides encryption-key");
        check(key_a != nullptr && key_a->data == identity.public_identity[0],
              "A key rides encryption-class-a-key");
        check(key_c != nullptr && key_c->data == identity.public_identity[1],
              "C key rides encryption-class-c-key");
        check(success != nullptr && success->boolean, "success is true");
        const auto* device_uuid =
            private_data != nullptr ? entry(*private_data, "u") : nullptr;
        check(device_uuid != nullptr &&
                  device_uuid->string == "10111213-1415-1617-1819-1A1B1C1D1E1F",
              "private device data carries the device uuid");
    }

    if (unique != nullptr) {
        const auto watch_response = aw::BplistValue::make_dictionary({
            {"command", aw::BplistValue::make_integer(12)},
            {"unique-id", aw::BplistValue::make_string(unique->string)},
            {"identifier", aw::BplistValue::make_string("11111111-2222-3333-4444-555555555555")},
            {"success", aw::BplistValue::make_boolean(true)},
        });
        check(!exchange.peer_info_received(), "peer info not yet received");
        const auto none = exchange.accept(aw::encode_bplist(watch_response));
        check(!none.has_value() && exchange.peer_info_received(),
              "the correlated response completes the exchange");
    }

    aw::IdsDeviceInfoExchange second(device, identity);
    (void)second.begin();
    const auto wrong = aw::BplistValue::make_dictionary({
        {"command", aw::BplistValue::make_integer(12)},
        {"unique-id", aw::BplistValue::make_string("99999999-8888-7777-6666-555555555555")},
    });
    check(!second.accept(aw::encode_bplist(wrong)).has_value() && !second.peer_info_received(),
          "uncorrelated response ignored");

    bool threw = false;
    const std::uint8_t bad[] = {'n', 'o', 'p', 'e'};
    try {
        (void)exchange.accept(bad);
    } catch (const std::exception&) {
        threw = true;
    }
    check(threw, "malformed payload rejected");

    bool declined_threw = false;
    if (unique != nullptr) {
        const auto declined = aw::BplistValue::make_dictionary({
            {"command", aw::BplistValue::make_integer(12)},
            {"unique-id", aw::BplistValue::make_string(unique->string)},
            {"success", aw::BplistValue::make_boolean(false)},
        });
        try {
            (void)exchange.accept(aw::encode_bplist(declined));
        } catch (const std::exception&) {
            declined_threw = true;
        }
    }
    check(declined_threw, "declined response rejected");

    std::filesystem::remove(path);
    if (failures == 0) {
        std::printf("ids device info ok\n");
        return 0;
    }
    std::fprintf(stderr, "%d checks failed\n", failures);
    return 1;
}
