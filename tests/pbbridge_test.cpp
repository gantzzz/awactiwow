#include "aw/pbbridge.hpp"

#include <cstdint>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <zlib.h>

#include "aw/locale_archive.hpp"

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

template <typename Callback>
void rejects(Callback callback, std::string_view message) {
    try {
        callback();
        check(false, message);
    } catch (const std::invalid_argument&) {
    }
}

Bytes hex(std::string_view text) {
    Bytes out;
    int nibble = -1;
    for (char item : text) {
        if (item == ' ') continue;
        const int value = item >= 'a' ? item - 'a' + 10 : item >= 'A' ? item - 'A' + 10 : item - '0';
        if (nibble < 0) nibble = value;
        else {
            out.push_back(static_cast<std::uint8_t>((nibble << 4) | value));
            nibble = -1;
        }
    }
    return out;
}

Bytes gzip_of(std::span<const std::uint8_t> plain) {
    z_stream stream{};
    if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        throw std::runtime_error("gzip");
    }
    Bytes out(plain.size() + 64);
    stream.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(plain.data()));
    stream.avail_in = static_cast<uInt>(plain.size());
    stream.next_out = out.data();
    stream.avail_out = static_cast<uInt>(out.size());
    if (deflate(&stream, Z_FINISH) != Z_STREAM_END) {
        deflateEnd(&stream);
        throw std::runtime_error("gzip finish");
    }
    out.resize(stream.total_out);
    deflateEnd(&stream);
    return out;
}
}  // namespace

int main() {
    check(aw::kPbBridgeService == "com.apple.private.alloy.pbbridge", "service name");
    check(aw::pbbridge_expects_response(aw::PbBridgeKind::prepare_initial_sync), "type 21 expects a reply");
    check(aw::pbbridge_is_response(aw::PbBridgeKind::prepare_initial_sync_response), "type 18 is the reply");

    aw::PbBridgeMessage fetch;
    fetch.kind = aw::PbBridgeKind::proxy_activation;
    fetch.primary = hex("010203");
    check(aw::encode_pbbridge(fetch) == hex("0a03010203"), "activation fetch wire");
    const auto decoded_fetch = aw::decode_pbbridge(aw::PbBridgeKind::proxy_activation, hex("0a03010203"));
    check(decoded_fetch.primary == fetch.primary && !decoded_fetch.has_secondary, "activation fetch decode");

    aw::PbBridgeMessage transfer;
    transfer.kind = aw::PbBridgeKind::proxy_activation;
    transfer.primary = hex("dead");
    transfer.secondary = hex("010203");
    transfer.has_secondary = true;
    check(aw::encode_pbbridge(transfer) == hex("0a02dead1203010203"), "activation data wire");
    const auto decoded_transfer = aw::decode_pbbridge(aw::PbBridgeKind::proxy_activation, hex("0a02dead1203010203"));
    check(decoded_transfer.primary == transfer.primary && decoded_transfer.secondary == transfer.secondary,
          "activation data decode");

    aw::PbBridgeMessage failed;
    failed.kind = aw::PbBridgeKind::activation_failed;
    failed.text = "failed";
    check(aw::encode_pbbridge(failed) == hex("0a066661696c6564"), "activation failed wire");
    check(aw::decode_pbbridge(aw::PbBridgeKind::activation_failed, hex("0a066661696c6564")).text == "failed",
          "activation failed decode");

    aw::PbBridgeMessage success;
    success.kind = aw::PbBridgeKind::activation_succeeded;
    check(aw::encode_pbbridge(success).empty(), "activation success is empty");
    check(aw::decode_pbbridge(aw::PbBridgeKind::activation_succeeded, {}).kind == aw::PbBridgeKind::activation_succeeded,
          "empty success decodes");

    aw::PbBridgeMessage buddy;
    buddy.kind = aw::PbBridgeKind::began_activating;
    buddy.integer = aw::kPbBridgeBuddyFinished;
    check(aw::encode_pbbridge(buddy) == hex("080a"), "buddy finished wire");
    check(aw::decode_pbbridge(aw::PbBridgeKind::began_activating, hex("080a")).integer == 10, "buddy finished decode");

    aw::PbBridgeMessage began;
    began.kind = aw::PbBridgeKind::began_activating;
    check(aw::encode_pbbridge(began).empty(), "began activating is empty");

    aw::PbBridgeMessage progress;
    progress.kind = aw::PbBridgeKind::update_sync_progress;
    progress.number = 0.5;
    progress.integer = 3;
    const auto progress_bytes = aw::encode_pbbridge(progress);
    const auto progress_back = aw::decode_pbbridge(aw::PbBridgeKind::update_sync_progress, progress_bytes);
    check(progress_back.number == 0.5 && progress_back.integer == 3, "sync progress round trip");

    aw::PbBridgeMessage language;
    language.kind = aw::PbBridgeKind::language_status;
    language.integer = 1;
    check(aw::encode_pbbridge(language) == hex("09000000000000f03f"), "language status 1");
    language.integer = 2;
    check(aw::encode_pbbridge(language) == hex("090000000000000040"), "language status 2");

    aw::PbBridgeMessage zone;
    zone.kind = aw::PbBridgeKind::computed_time_zone;
    zone.text = "Europe/Belgrade";
    check(aw::decode_pbbridge(aw::PbBridgeKind::computed_time_zone, aw::encode_pbbridge(zone)).text == zone.text,
          "time zone round trip");

    // Type 25: languages (field 1), locale (field 2), secure archive (field 3).
    aw::PbBridgeMessage locale;
    locale.kind = aw::PbBridgeKind::language_and_locale;
    locale.languages = {"en-US", "uk-UA"};
    locale.text = "uk_UA";
    locale.primary = aw::encode_locale_preferences({"en-US", "uk-UA"}, "uk_UA");
    const auto locale_bytes = aw::encode_pbbridge(locale);
    const auto locale_back = aw::decode_pbbridge(aw::PbBridgeKind::language_and_locale, locale_bytes);
    check(locale_back.languages == locale.languages, "languages round-trip");
    check(locale_back.text == "uk_UA", "locale round-trips");
    check(locale_back.primary == locale.primary, "locale archive round-trips");
    rejects(
        [&] {
            aw::PbBridgeMessage mismatched = locale;
            mismatched.primary = aw::encode_locale_preferences({"en-US"}, "uk_UA");
            (void)aw::encode_pbbridge(mismatched);
        },
        "locale fields must match the archive");

    const auto compressed = gzip_of(hex("0a03010203"));
    check(aw::decode_pbbridge(aw::PbBridgeKind::proxy_activation, compressed).primary == hex("010203"),
          "gzip activation fetch");

    for (const auto kind : {aw::PbBridgeKind::retry_activation, aw::PbBridgeKind::prepare_initial_sync,
                            aw::PbBridgeKind::prepare_initial_sync_response, aw::PbBridgeKind::nano_registry_normal,
                            aw::PbBridgeKind::can_begin_activation}) {
        aw::PbBridgeMessage message;
        message.kind = kind;
        check(aw::encode_pbbridge(message).empty(), "empty setup frame");
        check(aw::decode_pbbridge(kind, {}).kind == kind, "empty setup decode");
    }

    rejects([] { (void)aw::decode_pbbridge(aw::PbBridgeKind::proxy_activation, {}); }, "missing activation bytes");
    rejects([] {
        aw::PbBridgeMessage message;
        message.kind = aw::PbBridgeKind::update_sync_progress;
        message.number = 1.5;
        (void)aw::encode_pbbridge(message);
    }, "progress above one");
    rejects([] { (void)aw::decode_pbbridge(aw::PbBridgeKind::began_activating, hex("0801")); }, "wrong controller");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "pbbridge ok\n";
    return 0;
}
