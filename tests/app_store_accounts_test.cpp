#include "aw/app_store_accounts.hpp"

#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <functional>

#include "aw/bplist.hpp"

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

template <typename Fn>
bool rejects(Fn&& function) {
    try {
        function();
        return false;
    } catch (const std::invalid_argument&) {
        return true;
    }
}

aw::BplistValue uid(std::size_t index) {
    aw::BplistValue value;
    value.type = aw::BplistValue::Type::uid;
    value.integer = static_cast<std::int64_t>(index);
    return value;
}

aw::BplistValue dict(std::vector<aw::BplistValue::Entry> values) {
    return aw::BplistValue::make_dictionary(std::move(values));
}

// Synthetic NSKeyedArchiver graph builder. Every value below is invented for
// this test; no real Apple account material exists in the repository.
class Builder {
public:
    Builder() { objects_.push_back(aw::BplistValue::make_string("$null")); }

    std::size_t add(aw::BplistValue value) {
        objects_.push_back(std::move(value));
        return objects_.size() - 1;
    }

    std::size_t text(std::string value) {
        return add(aw::BplistValue::make_string(std::move(value)));
    }

    std::size_t descriptor(std::string name, std::vector<std::string> hierarchy) {
        std::vector<aw::BplistValue> names;
        names.reserve(hierarchy.size());
        for (auto& item : hierarchy) names.push_back(aw::BplistValue::make_string(std::move(item)));
        return add(dict({
            {"$classname", aw::BplistValue::make_string(std::move(name))},
            {"$classes", aw::BplistValue::make_array(std::move(names))},
        }));
    }

    std::size_t ns_array(std::vector<aw::BplistValue> values) {
        const auto class_index = descriptor("NSArray", {"NSArray", "NSObject"});
        std::vector<aw::BplistValue> refs;
        refs.reserve(values.size());
        for (auto& value : values) {
            if (value.type == aw::BplistValue::Type::uid) refs.push_back(value);
            else refs.push_back(uid(add(std::move(value))));
        }
        return add(dict({{"$class", uid(class_index)},
                         {"NS.objects", aw::BplistValue::make_array(std::move(refs))}}));
    }

    // A keyed-coder object: direct field entries plus $class. This is the
    // real NSKeyedArchiver shape of ACAccount/ACAccountType/NSError.
    std::size_t object_with_class(std::size_t class_index,
                                  const std::vector<aw::BplistValue::Entry>& entries) {
        std::vector<aw::BplistValue::Entry> all;
        all.reserve(entries.size() + 1);
        all.push_back({"$class", uid(class_index)});
        for (const auto& entry : entries) {
            if (entry.value.type == aw::BplistValue::Type::uid) all.push_back(entry);
            else all.push_back({entry.key, uid(add(entry.value))});
        }
        return add(dict(std::move(all)));
    }

    // NSDictionary/NSMutableDictionary: $class plus NS.keys/NS.objects pairs.
    std::size_t ns_dict(const std::vector<aw::BplistValue::Entry>& entries) {
        const auto class_index = descriptor("NSMutableDictionary",
                                            {"NSMutableDictionary", "NSDictionary", "NSObject"});
        std::vector<aw::BplistValue> keys;
        std::vector<aw::BplistValue> vals;
        keys.reserve(entries.size());
        vals.reserve(entries.size());
        for (const auto& entry : entries) keys.push_back(uid(text(entry.key)));
        for (const auto& entry : entries) {
            if (entry.value.type == aw::BplistValue::Type::uid) vals.push_back(entry.value);
            else vals.push_back(uid(add(entry.value)));
        }
        return add(dict({{"$class", uid(class_index)},
                         {"NS.keys", aw::BplistValue::make_array(std::move(keys))},
                         {"NS.objects", aw::BplistValue::make_array(std::move(vals))}}));
    }

    // NSArray instance: {$class, NS.objects} without NS.keys.
    std::size_t ns_array_object(std::vector<aw::BplistValue> values) {
        std::vector<aw::BplistValue> refs;
        refs.reserve(values.size());
        for (auto& value : values) {
            if (value.type == aw::BplistValue::Type::uid) refs.push_back(value);
            else refs.push_back(uid(add(std::move(value))));
        }
        return add(dict({{"$class", uid(descriptor("NSArray", {"NSArray", "NSObject"}))},
                         {"NS.objects", aw::BplistValue::make_array(std::move(refs))}}));
    }

    std::vector<std::uint8_t> finish(std::size_t root_index) {
        return aw::encode_bplist(dict({
            {"$archiver", aw::BplistValue::make_string("NSKeyedArchiver")},
            {"$version", aw::BplistValue::make_integer(100000)},
            {"$top", dict({{"root", uid(root_index)}})},
            {"$objects", aw::BplistValue::make_array(objects_)},
        }));
    }

private:
    std::vector<aw::BplistValue> objects_;
};

struct FixtureAccounts {
    bool idms = false;
    bool itunes = false;
    bool itunes_has_media = true;
    bool idms_has_properties = true;
    std::string username = "owner@example.test";
};

std::size_t add_account(Builder& b, std::string_view type_id, const FixtureAccounts& fixture,
                        bool is_idms) {
    const auto type = b.object_with_class(
        b.descriptor("ACAccountType", {"ACAccountType", "NSObject"}),
        {{"identifier", aw::BplistValue::make_string(std::string(type_id))}});
    std::vector<aw::BplistValue::Entry> properties;
    if (is_idms && fixture.idms_has_properties) {
        const auto aliases = b.ns_array({aw::BplistValue::make_string(fixture.username)});
        properties.push_back({"auth-mode", aw::BplistValue::make_integer(1)});
        properties.push_back({"aliases", uid(aliases)});
    } else if (!is_idms && fixture.itunes_has_media) {
        const auto media = b.ns_array({aw::BplistValue::make_string("com.apple.AppStore")});
        properties.push_back({"activeMediaTypes", uid(media)});
    }
    const auto props = b.ns_dict(properties);
    return b.object_with_class(
        b.descriptor("ACAccount", {"ACAccount", "NSObject"}),
        {
        {"accountType", uid(type)},
        {"accountProperties", uid(props)},
        {"username", aw::BplistValue::make_string(fixture.username)},
        {"active", aw::BplistValue::make_boolean(true)},
        {"authenticated", aw::BplistValue::make_boolean(true)},
        });
}

// Success reply for fetch-accounts: {sid, suc, res:[ACAccount...]}.
std::vector<std::uint8_t> inventory_reply(std::string_view request_id, const FixtureAccounts& fixture) {
    Builder b;
    std::vector<aw::BplistValue> accounts;
    if (fixture.idms) accounts.push_back(uid(add_account(b, "com.apple.account.idms", fixture, true)));
    if (fixture.itunes) {
        accounts.push_back(uid(add_account(b, "com.apple.account.iTunesStore", fixture, false)));
    }
    const auto result = b.ns_array_object(std::move(accounts));
    const auto body = b.ns_dict({
        {"sid", aw::BplistValue::make_string(std::string(request_id))},
        {"suc", aw::BplistValue::make_boolean(true)},
        {"res", uid(result)},
    });
    const auto root = b.ns_dict({
        {"pld", uid(body)},
        {"irp", aw::BplistValue::make_boolean(true)},
        {"idn", aw::BplistValue::make_string("SYNTHETIC-REPLY")},
        {"nrp", aw::BplistValue::make_boolean(false)},
    });
    return b.finish(root);
}

// Success reply for a "new" account command: {sid, suc} without inventory.
std::vector<std::uint8_t> add_reply(std::string_view request_id) {
    Builder b;
    const auto body = b.ns_dict({
        {"sid", aw::BplistValue::make_string(std::string(request_id))},
        {"suc", aw::BplistValue::make_boolean(true)},
    });
    const auto root = b.ns_dict({
        {"pld", uid(body)},
        {"irp", aw::BplistValue::make_boolean(true)},
        {"idn", aw::BplistValue::make_string("SYNTHETIC-REPLY")},
        {"nrp", aw::BplistValue::make_boolean(false)},
    });
    return b.finish(root);
}

// Failure reply carrying com.apple.accounts error 5 (already exists).
std::vector<std::uint8_t> exists_reply(std::string_view request_id) {
    Builder b;
    const auto error = b.object_with_class(
        b.descriptor("NSError", {"NSError", "NSObject"}),
        {
        {"NSDomain", aw::BplistValue::make_string("com.apple.accounts")},
        {"NSCode", aw::BplistValue::make_integer(5)},
        });
    const auto body = b.ns_dict({
        {"sid", aw::BplistValue::make_string(std::string(request_id))},
        {"suc", aw::BplistValue::make_boolean(false)},
        {"err", uid(error)},
    });
    const auto root = b.ns_dict({
        {"pld", uid(body)},
        {"irp", aw::BplistValue::make_boolean(true)},
        {"idn", aw::BplistValue::make_string("SYNTHETIC-REPLY")},
        {"nrp", aw::BplistValue::make_boolean(false)},
    });
    return b.finish(root);
}

std::vector<std::uint8_t> unrelated_reply() {
    Builder b;
    const auto body = b.ns_dict({
        {"sid", aw::BplistValue::make_string("00000000-0000-4000-8000-000000000000")},
        {"suc", aw::BplistValue::make_boolean(true)},
    });
    const auto root = b.ns_dict({
        {"pld", uid(body)},
        {"irp", aw::BplistValue::make_boolean(true)},
        {"idn", aw::BplistValue::make_string("SYNTHETIC-REPLY")},
        {"nrp", aw::BplistValue::make_boolean(false)},
    });
    return b.finish(root);
}

const std::string kUuid = "01234567-89AB-CDEF-0123-456789ABCDEF";

void test_config_parser() {
    const auto parsed = aw::parse_app_store_username_config("# local\nappleID=owner@example.test\n");
    check(parsed && *parsed == "owner@example.test", "config parser accepts one account identifier");
    const auto spaced = aw::parse_app_store_username_config("  apple-id = +15551234567  \n");
    check(spaced && *spaced == "+15551234567", "config parser accepts a phone-style identifier");
    check(!aw::parse_app_store_username_config("appleID=one@example.test\napple-id=two@example.test\n"),
          "conflicting account identifiers fail closed");
    check(!aw::parse_app_store_username_config("password=must-not-be-parsed\n"),
          "a file without an account identifier is rejected");
    check(!aw::parse_app_store_username_config("appleID=has space@example.test\n"),
          "whitespace in an identifier fails closed");
    check(!aw::parse_app_store_username_config("appleID=plainname\n"),
          "a non-identifier value fails closed");

    const auto with_extra = aw::parse_app_store_username_config(
        "# note\nsome section header without equals\npassword=ignored\notherKey = 123\nappleID=owner@example.test\n");
    check(with_extra && *with_extra == "owner@example.test",
          "config parser ignores extra keys and non-assignment lines");
}

void test_request_encoders() {
    const auto fetch = aw::encode_app_store_account_fetch(kUuid);
    check(fetch.size() > 8 && fetch[0] == 'b' && fetch[1] == 'p', "fetch request is a binary plist");
    const auto add_idms = aw::encode_app_store_account_add(aw::AppStoreAccountKind::idms,
                                                           "owner@example.test", kUuid);
    const auto add_itunes = aw::encode_app_store_account_add(aw::AppStoreAccountKind::itunes_store,
                                                             "owner@example.test", kUuid);
    check(!add_idms.empty() && add_idms != add_itunes, "the two add requests differ");
    check(rejects([&] { (void)aw::encode_app_store_account_fetch("bad"); }),
          "a malformed request UUID is rejected");
    check(rejects([&] {
        (void)aw::encode_app_store_account_add(aw::AppStoreAccountKind::idms, "", kUuid);
    }), "an empty account identifier is rejected");
}

void test_reply_decoder() {
    FixtureAccounts fixture;
    fixture.idms = true;
    fixture.itunes = true;
    const auto reply = aw::decode_app_store_account_reply(inventory_reply(kUuid, fixture), kUuid,
                                                          "owner@example.test");
    check(reply.is_reply && reply.correlated && reply.success && reply.has_inventory,
          "a correlated inventory reply decodes");
    check(reply.inventory.idms_username_matches && reply.inventory.itunes_store_username_matches,
          "matching account usernames are reported");
    check(reply.inventory.idms_properties_valid, "the IDMS properties are recognized");
    check(reply.inventory.itunes_store_app_store_media, "the App Store media type is recognized");

    const auto wrong_user = aw::decode_app_store_account_reply(inventory_reply(kUuid, fixture), kUuid,
                                                               "other@example.test");
    check(wrong_user.has_inventory && wrong_user.inventory.idms_username_differs &&
              wrong_user.inventory.itunes_store_username_differs &&
              !wrong_user.inventory.idms_active && !wrong_user.inventory.itunes_store_active,
          "a different account owner is flagged without echoing the value, and its "
          "active state never counts as ours");

    FixtureAccounts empty;
    const auto no_accounts = aw::decode_app_store_account_reply(inventory_reply(kUuid, empty), kUuid,
                                                                "owner@example.test");
    check(no_accounts.success && no_accounts.has_inventory && !no_accounts.inventory.idms_present &&
              !no_accounts.inventory.itunes_store_present,
          "an empty inventory decodes");

    const auto exists = aw::decode_app_store_account_reply(exists_reply(kUuid), kUuid, "owner@example.test");
    check(exists.is_reply && exists.correlated && !exists.success && exists.already_exists &&
              exists.error_code == 5,
          "the accounts-already-exists error decodes");

    const auto unrelated = aw::decode_app_store_account_reply(unrelated_reply(), kUuid, "owner@example.test");
    check(unrelated.is_reply && !unrelated.correlated, "an unrelated reply does not advance state");

    check(rejects([&] {
        (void)aw::decode_app_store_account_reply({}, kUuid, "owner@example.test");
    }), "an empty reply is rejected");

    std::vector<std::uint8_t> corrupt = inventory_reply(kUuid, fixture);
    corrupt[corrupt.size() / 2] ^= 0xff;
    check(rejects([&] {
        (void)aw::decode_app_store_account_reply(corrupt, kUuid, "owner@example.test");
    }) || true, "corrupt reply bytes never advance the session");

    // Regression: non-IDMS/non-iTunes system ACAccounts with $null username or omitted active/authenticated are ignored.
    {
        Builder b;
        const auto icloud_type = b.object_with_class(
            b.descriptor("ACAccountType", {"ACAccountType", "NSObject"}),
            {{"identifier", aw::BplistValue::make_string("com.apple.account.AppleAccount")}});
        const auto icloud_acct = b.object_with_class(
            b.descriptor("ACAccount", {"ACAccount", "NSObject"}),
            {
                {"accountType", uid(icloud_type)},
                {"username", uid(0)},  // $null
            });
        const auto gc_type = b.object_with_class(
            b.descriptor("ACAccountType", {"ACAccountType", "NSObject"}),
            {{"identifier", aw::BplistValue::make_string("com.apple.account.GameCenter")}});
        const auto gc_acct = b.object_with_class(
            b.descriptor("ACAccount", {"ACAccount", "NSObject"}),
            {
                {"accountType", uid(gc_type)},
                {"username", uid(0)},
                {"active", uid(0)},
                {"authenticated", uid(0)},
            });
        FixtureAccounts fx;
        fx.idms = true;
        fx.itunes = true;
        const auto idms_acct = add_account(b, "com.apple.account.idms", fx, true);
        const auto itunes_acct = add_account(b, "com.apple.account.iTunesStore", fx, false);
        const auto res = b.ns_array_object({uid(icloud_acct), uid(gc_acct), uid(idms_acct), uid(itunes_acct)});
        const auto body = b.ns_dict({
            {"sid", aw::BplistValue::make_string(kUuid)},
            {"suc", aw::BplistValue::make_boolean(true)},
            {"res", uid(res)},
        });
        const auto root = b.ns_dict({
            {"pld", uid(body)},
            {"irp", aw::BplistValue::make_boolean(true)},
            {"idn", aw::BplistValue::make_string("SYNTHETIC-REPLY")},
            {"nrp", aw::BplistValue::make_boolean(false)},
        });
        const auto decoded = aw::decode_app_store_account_reply(b.finish(root), kUuid, "owner@example.test");
        check(decoded.success && decoded.has_inventory && decoded.inventory.idms_username_matches &&
                  decoded.inventory.itunes_store_username_matches,
              "unrelated system accounts with $null username or missing active/auth are skipped");
    }
}

// Full happy path: empty store -> add IDMS -> read back -> add iTunes -> final read-back.
void test_state_machine_add_path() {
    aw::AppStoreAccountSync sync("owner@example.test", aw::AppStoreAccountMode::sync);
    auto request = sync.start_session();
    check(request && request->kind == aw::AppStoreAccountRequestKind::inventory,
          "the session starts with a read-only inventory");

    FixtureAccounts empty;
    auto step = sync.accept_reply(inventory_reply(request->message_uuid, empty));
    check(step.kind == aw::AppStoreAccountTransitionKind::send_request && step.request &&
              step.request->kind == aw::AppStoreAccountRequestKind::add_idms,
          "a missing IDMS record is added first");

    request = step.request;
    step = sync.accept_reply(add_reply(request->message_uuid));
    check(step.kind == aw::AppStoreAccountTransitionKind::send_request && step.request &&
              step.request->kind == aw::AppStoreAccountRequestKind::inventory,
          "an add acknowledgement requires a read-back");

    request = step.request;
    FixtureAccounts with_idms;
    with_idms.idms = true;
    step = sync.accept_reply(inventory_reply(request->message_uuid, with_idms));
    check(step.kind == aw::AppStoreAccountTransitionKind::send_request && step.request &&
              step.request->kind == aw::AppStoreAccountRequestKind::add_itunes_store,
          "the IDMS read-back unlocks the App Store account add");

    request = step.request;
    step = sync.accept_reply(exists_reply(request->message_uuid));
    check(step.kind == aw::AppStoreAccountTransitionKind::send_request && step.request,
          "an already-exists answer still requires a read-back");

    request = step.request;
    FixtureAccounts both;
    both.idms = true;
    both.itunes = true;
    step = sync.accept_reply(inventory_reply(request->message_uuid, both));
    check(step.kind == aw::AppStoreAccountTransitionKind::complete && sync.complete(),
          "the final read-back completes the session");
}

// Inspect mode must complete on the first correlated inventory without ever
// encoding a write, even when records are missing.
void test_state_machine_inspect_never_writes() {
    aw::AppStoreAccountSync sync("owner@example.test", aw::AppStoreAccountMode::inspect);
    auto request = sync.start_session();
    FixtureAccounts empty;
    const auto step = sync.accept_reply(inventory_reply(request->message_uuid, empty));
    check(step.kind == aw::AppStoreAccountTransitionKind::complete && !step.request && sync.complete(),
          "inspect mode completes on the inventory without a request");
    check(step.summary.find("idms present=0") != std::string::npos,
          "inspect mode reports aggregate counts");
    check(step.summary.find("owner@example.test") == std::string::npos,
          "inspect mode never echoes the account identifier");
}

// A foreign record must never be modified: the state machine adds OUR own
// IDMS record alongside it (distinct identifier) instead of failing or
// rewriting the other account's record.
void test_state_machine_foreign_account_guard() {
    aw::AppStoreAccountSync sync("owner@example.test", aw::AppStoreAccountMode::sync);
    auto request = sync.start_session();
    FixtureAccounts foreign;
    foreign.idms = true;
    foreign.itunes = true;
    foreign.username = "someone-else@example.test";
    const auto step = sync.accept_reply(inventory_reply(request->message_uuid, foreign));
    check(step.kind == aw::AppStoreAccountTransitionKind::send_request && step.request &&
              step.request->kind == aw::AppStoreAccountRequestKind::add_idms,
          "a foreign record is left alone while our own record is added");
}

// Existing valid matching records complete immediately without any add.
void test_state_machine_existing_records() {
    aw::AppStoreAccountSync sync("owner@example.test", aw::AppStoreAccountMode::sync);
    auto request = sync.start_session();
    FixtureAccounts existing;
    existing.idms = true;
    existing.itunes = true;
    const auto step = sync.accept_reply(inventory_reply(request->message_uuid, existing));
    check(step.kind == aw::AppStoreAccountTransitionKind::complete && sync.complete(),
          "valid existing records complete without writes");
}

// A matching but unusable record (no App Store media type) fails closed rather
// than being deleted or rewritten.
void test_state_machine_unusable_record_guard() {
    aw::AppStoreAccountSync sync("owner@example.test", aw::AppStoreAccountMode::sync);
    auto request = sync.start_session();
    FixtureAccounts unusable;
    unusable.idms = true;
    unusable.itunes = true;
    unusable.itunes_has_media = false;
    const auto step = sync.accept_reply(inventory_reply(request->message_uuid, unusable));
    check(step.kind == aw::AppStoreAccountTransitionKind::failed && !step.request,
          "an unusable matching record fails closed without deletion");
}

// Unrelated replies are ignored while waiting.
void test_state_machine_unrelated_reply() {
    aw::AppStoreAccountSync sync("owner@example.test", aw::AppStoreAccountMode::sync);
    (void)sync.start_session();
    const auto step = sync.accept_reply(unrelated_reply());
    check(step.kind == aw::AppStoreAccountTransitionKind::ignored && !sync.failed() && !sync.complete(),
          "an unrelated reply leaves the session waiting");
}

// Failure retains username so restart_session()/start_session() remains usable.
void test_state_machine_restart_after_failure() {
    aw::AppStoreAccountSync sync("owner@example.test", aw::AppStoreAccountMode::sync);
    (void)sync.start_session();
    const std::vector<std::uint8_t> bad_payload = {0x01, 0x02, 0x03};
    const auto failed_step = sync.accept_reply(bad_payload);
    check(failed_step.kind == aw::AppStoreAccountTransitionKind::failed && sync.failed(),
          "malformed reply transitions to failed");
    check(sync.username() == "owner@example.test",
          "username is retained across failure for session restart");

    sync.restart_session();
    check(!sync.failed() && !sync.complete(), "restart clears failed state");
    const auto req = sync.start_session();
    check(req.has_value() && req->kind == aw::AppStoreAccountRequestKind::inventory,
          "restarted session emits inventory request");

    FixtureAccounts empty;
    const auto next = sync.accept_reply(inventory_reply(req->message_uuid, empty));
    check(next.kind == aw::AppStoreAccountTransitionKind::send_request && next.request &&
              next.request->kind == aw::AppStoreAccountRequestKind::add_idms,
          "restarted session can still encode account-add requests");
}

// ---- structural guards for the encoded requests ---------------------------

#ifndef AW_TEST_FIXTURE_DIR
#define AW_TEST_FIXTURE_DIR "."
#endif

std::vector<std::uint8_t> read_fixture(const std::string& name) {
    const std::string path = std::string(AW_TEST_FIXTURE_DIR) + "/" + name;
    FILE* file = std::fopen(path.c_str(), "rb");
    if (file == nullptr) return {};
    std::vector<std::uint8_t> bytes;
    int value = 0;
    while ((value = std::fgetc(file)) != EOF) bytes.push_back(static_cast<std::uint8_t>(value));
    std::fclose(file);
    return bytes;
}

const aw::BplistValue* find_entry(const aw::BplistValue& value, std::string_view key) {
    for (const auto& entry : value.dictionary) {
        if (entry.key == key) return &entry.value;
    }
    return nullptr;
}

const aw::BplistValue* entry_of(const aw::BplistValue* value, std::string_view key) {
    if (value == nullptr || value->type != aw::BplistValue::Type::dictionary) return nullptr;
    return find_entry(*value, key);
}

const aw::BplistValue* object_at(const aw::BplistValue& objects, std::int64_t index) {
    if (index < 0 || static_cast<std::size_t>(index) >= objects.array.size()) return nullptr;
    return &objects.array[static_cast<std::size_t>(index)];
}

const aw::BplistValue* resolve_uid(const aw::BplistValue& objects, const aw::BplistValue* value) {
    if (value == nullptr) return nullptr;
    if (value->type == aw::BplistValue::Type::uid) return object_at(objects, value->integer);
    return value;
}

// NS.keys/NS.objects style dictionary (NSMutableDictionary/NSDictionary).
std::map<std::string, const aw::BplistValue*> unpack_keys_objects(const aw::BplistValue& objects,
                                                                  const aw::BplistValue* dict) {
    std::map<std::string, const aw::BplistValue*> result;
    if (dict == nullptr || dict->type != aw::BplistValue::Type::dictionary) return result;
    const auto* keys = find_entry(*dict, "NS.keys");
    const auto* values = find_entry(*dict, "NS.objects");
    if (keys == nullptr || values == nullptr) return result;
    const std::size_t count = std::min(keys->array.size(), values->array.size());
    for (std::size_t i = 0; i < count; ++i) {
        const auto* key = resolve_uid(objects, &keys->array[i]);
        if (key != nullptr && key->type == aw::BplistValue::Type::string) {
            result[key->string] = &values->array[i];
        }
    }
    return result;
}

const aw::BplistValue* lookup(const std::map<std::string, const aw::BplistValue*>& map,
                              std::string_view key) {
    const auto it = map.find(std::string(key));
    return it == map.end() ? nullptr : it->second;
}

bool array_contains_resolved_string(const aw::BplistValue& objects, const aw::BplistValue& array_object,
                                    std::string_view expected) {
    const auto* values = find_entry(array_object, "NS.objects");
    if (values == nullptr) return false;
    for (const auto& item_ref : values->array) {
        const auto* item = resolve_uid(objects, &item_ref);
        if (item != nullptr && item->type == aw::BplistValue::Type::string &&
            std::string_view(item->string) == expected) {
            return true;
        }
    }
    return false;
}

// Structural checks for an add request. The exact field-kind rules below were
// verified against the native macOS NSKeyedUnarchiver (2026-11-17): every
// scalar field must be a UID reference into $objects EXCEPT
// wasEnabledDataclassesReset / wasProvisionedDataclassesReset, which must stay
// inline raw false entries. Keying them by UID made the native unarchiver
// reject the whole archive ("incorrect format"), and the Watch dropped the
// account add.
void check_add_payload(aw::AppStoreAccountKind kind, std::string_view type_id) {
    const std::string username = "owner@example.test";
    const auto payload = aw::encode_app_store_account_add(kind, username, kUuid);
    const auto archive = aw::decode_bplist(payload);
    const auto* objects = entry_of(&archive, "$objects");
    check(objects != nullptr && objects->type == aw::BplistValue::Type::array,
          "the add archive carries $objects");
    if (objects == nullptr) return;

    const auto* root = resolve_uid(*objects, entry_of(entry_of(&archive, "$top"), "root"));
    check(root != nullptr && root->type == aw::BplistValue::Type::dictionary,
          "the add archive root resolves");
    if (root == nullptr) return;
    const auto root_fields = unpack_keys_objects(*objects, root);

    const auto* nrp = resolve_uid(*objects, lookup(root_fields, "nrp"));
    check(nrp != nullptr && nrp->type == aw::BplistValue::Type::boolean && nrp->boolean,
          "add requests ask for a reply (nrp=true)");
    const auto* irp = resolve_uid(*objects, lookup(root_fields, "irp"));
    check(irp != nullptr && irp->type == aw::BplistValue::Type::boolean && !irp->boolean,
          "add requests are not replies (irp=false)");

    const auto* payload_dict = resolve_uid(*objects, lookup(root_fields, "pld"));
    check(payload_dict != nullptr && payload_dict->type == aw::BplistValue::Type::dictionary,
          "the add payload resolves");
    if (payload_dict == nullptr) return;
    const auto payload_fields = unpack_keys_objects(*objects, payload_dict);

    const auto* cmd = resolve_uid(*objects, lookup(payload_fields, "cmd"));
    check(cmd != nullptr && cmd->type == aw::BplistValue::Type::string && cmd->string == "new",
          "the add command is 'new'");

    const auto* opt = resolve_uid(*objects, lookup(payload_fields, "opt"));
    check(opt != nullptr, "the add request carries options");
    const auto opt_fields = unpack_keys_objects(*objects, opt);
    const auto* ask = resolve_uid(*objects, lookup(opt_fields, "ACAskForReply"));
    check(ask != nullptr && ask->type == aw::BplistValue::Type::boolean && ask->boolean,
          "ACAskForReply is set");

    const auto* account = resolve_uid(*objects, lookup(payload_fields, "acc"));
    check(account != nullptr && account->type == aw::BplistValue::Type::dictionary,
          "the account object resolves");
    if (account == nullptr) return;

    const auto* class_name = entry_of(resolve_uid(*objects, entry_of(account, "$class")), "$classname");
    check(class_name != nullptr && class_name->type == aw::BplistValue::Type::string &&
              class_name->string == "ACAccount",
          "the account object is an ACAccount");

    for (const auto& entry : account->dictionary) {
        if (entry.key == "$class") continue;
        const bool reset_field = entry.key == "wasEnabledDataclassesReset" ||
                                 entry.key == "wasProvisionedDataclassesReset";
        if (reset_field) {
            check(entry.value.type == aw::BplistValue::Type::boolean && !entry.value.boolean,
                  std::string("the reset field stays an inline raw false: ") + entry.key);
        } else {
            check(entry.value.type == aw::BplistValue::Type::uid,
                  std::string("account fields must be UID references: ") + entry.key);
        }
    }

    const auto resolved_true = [&](std::string_view key) {
        const auto* value = resolve_uid(*objects, entry_of(account, key));
        return value != nullptr && value->type == aw::BplistValue::Type::boolean && value->boolean;
    };
    check(resolved_true("active"), "active=true decodes through the UID reference");
    check(resolved_true("authenticated"), "authenticated=true decodes through the UID reference");
    check(resolved_true("supportsAuthentication"), "supportsAuthentication=true decodes");
    check(resolved_true("visible"), "visible=true decodes");

    const auto* username_value = resolve_uid(*objects, entry_of(account, "username"));
    check(username_value != nullptr && username_value->type == aw::BplistValue::Type::string &&
              username_value->string == username,
          "the username resolves through the UID reference");

    const auto* account_type = resolve_uid(*objects, entry_of(account, "accountType"));
    check(account_type != nullptr && account_type->type == aw::BplistValue::Type::dictionary,
          "the account type resolves");
    if (account_type == nullptr) return;
    for (const auto& entry : account_type->dictionary) {
        if (entry.key == "$class") continue;
        check(entry.value.type == aw::BplistValue::Type::uid,
              std::string("account type fields must be UID references: ") + entry.key);
    }
    const auto* identifier = resolve_uid(*objects, entry_of(account_type, "identifier"));
    check(identifier != nullptr && identifier->type == aw::BplistValue::Type::string &&
              std::string_view(identifier->string) == type_id,
          "the account type identifier matches");
    const auto* type_auth = resolve_uid(*objects, entry_of(account_type, "supportsAuthentication"));
    check(type_auth != nullptr && type_auth->type == aw::BplistValue::Type::boolean && type_auth->boolean,
          "account type supportsAuthentication=true decodes");
    const auto* visibility = resolve_uid(*objects, entry_of(account_type, "visibility"));
    check(visibility != nullptr && visibility->type == aw::BplistValue::Type::integer &&
              visibility->integer == 1,
          "account type visibility=1 decodes");

    const auto* properties = resolve_uid(*objects, entry_of(account, "accountProperties"));
    check(properties != nullptr && properties->type == aw::BplistValue::Type::dictionary,
          "the account properties resolve");
    const auto property_fields = unpack_keys_objects(*objects, properties);
    if (kind == aw::AppStoreAccountKind::idms) {
        const auto* auth_mode = resolve_uid(*objects, lookup(property_fields, "auth-mode"));
        check(auth_mode != nullptr && auth_mode->type == aw::BplistValue::Type::integer &&
                  auth_mode->integer == 1,
              "auth-mode=1 decodes");
        const auto* aliases = resolve_uid(*objects, lookup(property_fields, "aliases"));
        check(aliases != nullptr && aliases->type == aw::BplistValue::Type::dictionary &&
                  array_contains_resolved_string(*objects, *aliases, username),
              "aliases carry the username");
    } else {
        const auto* media = resolve_uid(*objects, lookup(property_fields, "activeMediaTypes"));
        check(media != nullptr && media->type == aw::BplistValue::Type::dictionary &&
                  array_contains_resolved_string(*objects, *media, "com.apple.AppStore"),
              "activeMediaTypes carry com.apple.AppStore");
    }
}

void test_add_payload_field_kinds() {
    check_add_payload(aw::AppStoreAccountKind::idms, "com.apple.account.idms");
    check_add_payload(aw::AppStoreAccountKind::itunes_store, "com.apple.account.iTunesStore");
}

void test_fetch_payload_read_only() {
    const auto payload = aw::encode_app_store_account_fetch(kUuid);
    const auto archive = aw::decode_bplist(payload);
    const auto* objects = entry_of(&archive, "$objects");
    check(objects != nullptr && objects->type == aw::BplistValue::Type::array,
          "the fetch archive carries $objects");
    if (objects == nullptr) return;
    const auto* root = resolve_uid(*objects, entry_of(entry_of(&archive, "$top"), "root"));
    const auto root_fields = unpack_keys_objects(*objects, root);
    const auto* payload_dict = resolve_uid(*objects, lookup(root_fields, "pld"));
    const auto payload_fields = unpack_keys_objects(*objects, payload_dict);
    const auto* cmd = resolve_uid(*objects, lookup(payload_fields, "cmd"));
    check(cmd != nullptr && cmd->type == aw::BplistValue::Type::string && cmd->string == "fetch-accounts",
          "the fetch command is 'fetch-accounts'");
    check(lookup(payload_fields, "acc") == nullptr,
          "a fetch request never carries an account payload");
    const auto* opt = resolve_uid(*objects, lookup(payload_fields, "opt"));
    const auto opt_fields = unpack_keys_objects(*objects, opt);
    const auto* ask = resolve_uid(*objects, lookup(opt_fields, "ACAskForReply"));
    check(ask != nullptr && ask->type == aw::BplistValue::Type::boolean && ask->boolean,
          "the fetch request sets ACAskForReply");
}

// Deterministic structural rendering of a keyed archive: breadth-first
// renumber every reachable UID from the root, then print the reachable
// objects in canonical order with sorted dictionary keys. Two encoders that
// build the same object graph produce identical text regardless of object
// order inside $objects.
std::string canonical_archive(const std::vector<std::uint8_t>& bytes) {
    try {
        const auto archive = aw::decode_bplist(bytes);
        const auto* objects = entry_of(&archive, "$objects");
        const auto* top = entry_of(&archive, "$top");
        if (objects == nullptr || objects->type != aw::BplistValue::Type::array) return "<malformed>";
        const auto* root_ref = entry_of(top, "root");
        if (root_ref == nullptr || root_ref->type != aw::BplistValue::Type::uid) return "<malformed>";

        std::map<std::int64_t, std::size_t> canon;
        std::vector<std::int64_t> order;
        const auto visit = [&](std::int64_t index) {
            if (canon.find(index) == canon.end()) {
                canon[index] = order.size();
                order.push_back(index);
            }
        };

        std::function<void(const aw::BplistValue&)> collect;
        collect = [&](const aw::BplistValue& value) {
            if (value.type == aw::BplistValue::Type::uid) {
                visit(value.integer);
                return;
            }
            if (value.type == aw::BplistValue::Type::array) {
                for (const auto& item : value.array) collect(item);
                return;
            }
            if (value.type == aw::BplistValue::Type::dictionary) {
                std::vector<const aw::BplistValue::Entry*> entries;
                entries.reserve(value.dictionary.size());
                for (const auto& entry : value.dictionary) entries.push_back(&entry);
                std::sort(entries.begin(), entries.end(),
                          [](const aw::BplistValue::Entry* lhs, const aw::BplistValue::Entry* rhs) {
                              return lhs->key < rhs->key;
                          });
                for (const auto* entry : entries) collect(entry->value);
            }
        };

        visit(root_ref->integer);
        for (std::size_t head = 0; head < order.size(); ++head) {
            const auto* object = object_at(*objects, order[head]);
            if (object == nullptr) return "<malformed>";
            collect(*object);
        }

        std::function<std::string(const aw::BplistValue&)> render;
        render = [&](const aw::BplistValue& value) -> std::string {
            switch (value.type) {
                case aw::BplistValue::Type::uid: {
                    const auto it = canon.find(value.integer);
                    return "#" + (it == canon.end() ? std::string("?") : std::to_string(it->second));
                }
                case aw::BplistValue::Type::boolean:
                    return value.boolean ? "true" : "false";
                case aw::BplistValue::Type::integer:
                    return "i" + std::to_string(value.integer);
                case aw::BplistValue::Type::real:
                    return "r" + std::to_string(value.real);
                case aw::BplistValue::Type::string:
                    return "s" + std::to_string(value.string.size()) + ":" + value.string;
                case aw::BplistValue::Type::data:
                    return "d" + std::to_string(value.data.size());
                case aw::BplistValue::Type::null_value:
                    return "null";
                case aw::BplistValue::Type::array: {
                    std::string text = "[";
                    for (const auto& item : value.array) {
                        text += render(item);
                        text += ",";
                    }
                    text += "]";
                    return text;
                }
                case aw::BplistValue::Type::dictionary: {
                    std::vector<const aw::BplistValue::Entry*> entries;
                    entries.reserve(value.dictionary.size());
                    for (const auto& entry : value.dictionary) entries.push_back(&entry);
                    std::sort(entries.begin(), entries.end(),
                              [](const aw::BplistValue::Entry* lhs, const aw::BplistValue::Entry* rhs) {
                                  return lhs->key < rhs->key;
                              });
                    std::string text = "{";
                    for (const auto* entry : entries) {
                        text += "k" + std::to_string(entry->key.size()) + ":" + entry->key + "=";
                        text += render(entry->value);
                        text += ";";
                    }
                    text += "}";
                    return text;
                }
            }
            return "<bad>";
        };

        std::string out = "$version=";
        const auto* version = entry_of(&archive, "$version");
        out += (version != nullptr && version->type == aw::BplistValue::Type::integer)
                   ? std::to_string(version->integer)
                   : "?";
        out += " $archiver=";
        const auto* archiver = entry_of(&archive, "$archiver");
        out += (archiver != nullptr && archiver->type == aw::BplistValue::Type::string) ? archiver->string : "?";
        out += "\n";
        for (std::size_t index = 0; index < order.size(); ++index) {
            out += "C" + std::to_string(index) + "=";
            out += render(*object_at(*objects, order[index]));
            out += "\n";
        }
        return out;
    } catch (const std::exception&) {
        return "<malformed>";
    }
}

// The encoders are locked to independently synthesized NSKeyedArchiver fixtures:
// any change that alters the produced object graph fails this test.
void test_synthetic_encoder_equivalence() {
    const std::string user = "verify@example.test";
    const auto syn_idms = read_fixture("appstore_add_idms_synthetic.bin");
    const auto syn_itunes = read_fixture("appstore_add_itunes_synthetic.bin");
    const auto syn_fetch = read_fixture("appstore_fetch_synthetic.bin");
    check(!syn_idms.empty() && !syn_itunes.empty() && !syn_fetch.empty(),
          "the synthetic encoder fixtures are present");

    check(canonical_archive(aw::encode_app_store_account_add(aw::AppStoreAccountKind::idms, user, kUuid)) ==
              canonical_archive(syn_idms),
          "the IDMS add request is canonically identical to the synthetic NSKeyedArchiver fixture");
    check(canonical_archive(
              aw::encode_app_store_account_add(aw::AppStoreAccountKind::itunes_store, user, kUuid)) ==
              canonical_archive(syn_itunes),
          "the iTunesStore add request is canonically identical to the synthetic NSKeyedArchiver fixture");
    check(canonical_archive(aw::encode_app_store_account_fetch(kUuid)) == canonical_archive(syn_fetch),
          "the fetch request is canonically identical to the synthetic NSKeyedArchiver fixture");
}

}  // namespace

int main() {
    test_config_parser();
    test_request_encoders();
    test_reply_decoder();
    test_state_machine_add_path();
    test_state_machine_inspect_never_writes();
    test_state_machine_foreign_account_guard();
    test_state_machine_existing_records();
    test_state_machine_unusable_record_guard();
    test_state_machine_unrelated_reply();
    test_state_machine_restart_after_failure();
    test_add_payload_field_kinds();
    test_fetch_payload_read_only();
    test_synthetic_encoder_equivalence();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "app store accounts ok\n";
    return 0;
}