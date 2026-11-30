#include "aw/paired_sync.hpp"

#include <algorithm>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

#include "aw/bplist.hpp"

namespace {
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

bool rejected(auto&& call) {
    try {
        const auto unused = call();
        (void)unused;
        return false;
    } catch (const std::invalid_argument&) {
        return true;
    }
}
}  // namespace

int main() {
    // Reference vector: PairedSyncCodecTest
    // initialCompletionRoundTripsExactNpsAndBusinessState - the first eleven
    // bytes of the encoded completion for timestamp 800000000.5.
    const auto completion = aw::paired_sync_initial_sync_completion(800000000.5);
    const auto encoded = aw::encode_paired_sync(completion);
    const std::vector<std::uint8_t> expected_prefix = {0x09, 0x00, 0x00, 0x40, 0x00, 0x84,
                                                       0xd7, 0xc7, 0x41, 0x12, 0x14};
    check(encoded.size() > expected_prefix.size(), "completion encoding has the full shape");
    check(std::equal(expected_prefix.begin(), expected_prefix.end(), encoded.begin()),
          "completion prefix matches the reference bytes");

    const auto decoded = aw::decode_paired_sync(encoded);
    check(decoded.domain == aw::kPairedSyncDomain, "domain round-trips");
    check(decoded.timestamp == 800000000.5, "timestamp round-trips");
    check(decoded.keys.size() == 2, "two keys round-trip");
    check(aw::paired_sync_is_initial_sync_completion(decoded), "completion schema round-trips");

    // The beginning must carry the InitialSync activity label and must not
    // read as a completion.
    const auto started = aw::paired_sync_initial_sync_started(800000000.5);
    const auto started_round = aw::decode_paired_sync(aw::encode_paired_sync(started));
    check(!aw::paired_sync_is_initial_sync_completion(started_round), "beginning is not a completion");
    const auto* client = [&]() -> const aw::PairedSyncKey* {
        for (const auto& key : started_round.keys) {
            if (key.key == aw::kWatchSyncClientStateKey) return &key;
        }
        return nullptr;
    }();
    check(client != nullptr, "beginning carries the client state");
    if (client != nullptr) {
        const auto value = aw::decode_bplist(client->value);
        check(value.type == aw::BplistValue::Type::dictionary, "client state is a dictionary");
        bool has_labels = false;
        for (const auto& entry : value.dictionary) {
            if (entry.key == "activeActivityLabels" && entry.value.type == aw::BplistValue::Type::array &&
                entry.value.array.size() == 1 && entry.value.array.front().string == "InitialSync") {
                has_labels = true;
            }
        }
        check(has_labels, "beginning carries the InitialSync label");
    }

    const auto nanopref = aw::paired_sync_nanoprefsyncd_completion(800000000.5);
    const auto nanopref_round = aw::decode_paired_sync(aw::encode_paired_sync(nanopref));
    check(nanopref_round.domain == aw::kNanoPrefSyncDomain, "nanoprefsyncd domain round-trips");
    check(nanopref_round.keys.size() == 1 && nanopref_round.keys.front().key == aw::kPastInitialSyncKey,
          "nanoprefsyncd key round-trips");
    if (!nanopref_round.keys.empty()) {
        const auto value = aw::decode_bplist(nanopref_round.keys.front().value);
        check(value.type == aw::BplistValue::Type::boolean && value.boolean,
              "past-initial-sync is a true boolean");
    }

    // Service routing.
    check(aw::paired_sync_is_service(aw::kPairedSyncService), "paired sync service matches");
    check(aw::paired_sync_is_service(aw::kPreferenceSyncService), "preference sync fallback matches");
    check(!aw::paired_sync_is_service("com.apple.private.alloy.pbbridge"), "other services do not match");
    check(aw::paired_sync_is_inbound_user_defaults(0) && aw::paired_sync_is_inbound_user_defaults(2),
          "user-defaults types match");
    check(!aw::paired_sync_is_inbound_user_defaults(1), "other types do not match");

    // Peer progress: 3/100/3 completes, intermediate states do not.
    aw::PairedSyncPeerProgress progress;
    check(!progress.complete(), "empty progress is incomplete");
    progress.accept(started);
    check(!progress.complete(), "beginning progress is incomplete");
    // In practice only inbound Watch frames reach accept(); our own
    // completion publication never passes through the tracker.
    aw::PairedSyncMessage peer_watch;
    peer_watch.timestamp = 800000001.0;
    peer_watch.domain = std::string(aw::kPairedSyncDomain);
    peer_watch.keys.push_back(aw::PairedSyncKey{
        std::string(aw::kWatchSyncStateKey),
        aw::encode_bplist(aw::BplistValue::make_dictionary({
            {"version", aw::BplistValue::make_integer(1)},
            {"syncProgressState", aw::BplistValue::make_integer(3)},
            {"globalProgress", aw::BplistValue::make_integer(100)},
        })),
        false,
        false,
        false,
        0.0});
    progress.accept(peer_watch);
    check(!progress.complete(), "watch state alone is incomplete");
    aw::PairedSyncMessage peer_client;
    peer_client.timestamp = 800000002.0;
    peer_client.domain = std::string(aw::kPairedSyncDomain);
    peer_client.keys.push_back(aw::PairedSyncKey{
        std::string(aw::kWatchSyncClientStateKey),
        aw::encode_bplist(aw::BplistValue::make_dictionary({
            {"version", aw::BplistValue::make_integer(1)},
            {"syncProgressState", aw::BplistValue::make_integer(3)},
            {"syncSessionType", aw::BplistValue::make_integer(0)},
            {"migrationSync", aw::BplistValue::make_boolean(false)},
        })),
        false,
        false,
        false,
        0.0});
    progress.accept(peer_client);
    check(progress.complete(), "watch and client completion completes the progress");

    // Lax inbound: a foreign domain with arbitrary keys decodes.
    aw::PairedSyncMessage foreign;
    foreign.timestamp = 800000003.0;
    foreign.domain = "com.apple.coreaudio";
    foreign.keys.push_back(aw::PairedSyncKey{
        "HAENFeatureMandatory", aw::encode_bplist(aw::BplistValue::make_string("x")), false, false, false, 0.0});
    const auto foreign_round = aw::decode_paired_sync(aw::encode_paired_sync(foreign));
    check(foreign_round.domain == "com.apple.coreaudio", "foreign domain round-trips");
    aw::PairedSyncPeerProgress ignored;
    ignored.accept(foreign_round);
    check(!ignored.complete(), "foreign domains never advance progress");

    // Invalid inputs.
    check(rejected([] { return aw::decode_paired_sync({}); }), "empty payload is rejected");
    {
        aw::PairedSyncMessage bad;
        bad.timestamp = 1.0;
        bad.domain.clear();
        bad.keys.push_back(aw::PairedSyncKey{"k", {0x01}, false, false, false, 0.0});
        check(rejected([&] { return aw::encode_paired_sync(bad); }), "missing domain is rejected");
    }

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "paired sync ok\n";
    return 0;
}
