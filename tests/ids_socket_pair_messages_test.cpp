#include "aw/ids_socket_pair_messages.hpp"

#include <zlib.h>

#include <cstdlib>
#include <iostream>
#include <string_view>
#include <vector>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
template <typename Fn>
void rejects(Fn&& fn, std::string_view name) {
    try {
        fn();
        check(false, name);
    } catch (const std::invalid_argument&) {
        check(true, name);
    }
}

aw::IdsSocketPairFrame to_frame(const std::vector<std::uint8_t>& bytes) {
    aw::IdsSocketPairFrame frame;
    frame.command = bytes[0];
    frame.body.assign(bytes.begin() + 5, bytes.end());
    return frame;
}

std::vector<std::uint8_t> gzip_bytes(std::span<const std::uint8_t> input) {
    z_stream stream{};
    if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return {};
    }
    std::vector<std::uint8_t> output(input.size() + 64);
    stream.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(input.data()));
    stream.avail_in = static_cast<uInt>(input.size());
    stream.next_out = output.data();
    stream.avail_out = static_cast<uInt>(output.size());
    const int status = deflate(&stream, Z_FINISH);
    const std::size_t produced = output.size() - stream.avail_out;
    deflateEnd(&stream);
    if (status != Z_STREAM_END) return {};
    output.resize(produced);
    return output;
}

const std::string kUuid = "01234567-89AB-CDEF-0123-456789ABCDEF";
}  // namespace

int main() {
    // Canonical UUID forms.
    check(aw::is_canonical_uuid(kUuid), "an uppercase UUID is canonical");
    check(aw::is_canonical_uuid("01234567-89ab-cdef-0123-456789abcdef"), "a lowercase UUID is canonical");
    check(!aw::is_canonical_uuid("01234567-89AB-CDEF-0123456789ABCDEF"), "a UUID without the last hyphen is rejected");
    check(!aw::is_canonical_uuid("01234567-89AB-CDEF-0123-456789ABCDE"), "a short UUID is rejected");
    check(!aw::is_canonical_uuid("01234567-89AB-CDEF-0123-456789ABCDEG"), "a non-hex UUID is rejected");

    // Data message roundtrip with topic and app-ack flag.
    aw::IdsAppMessage data;
    data.kind = aw::IdsAppMessageKind::Data;
    data.command = aw::kIdsSocketPairData;
    data.sequence = 42;
    data.stream_id = 7;
    data.flags = static_cast<std::uint8_t>(aw::kIdsAppFlagHasTopic | aw::kIdsAppFlagWantsAppAck);
    data.message_uuid = kUuid;
    data.topic = "idscredentials";
    data.payload = {1, 2, 3, 4};
    const auto data_frame = aw::encode_ids_app_message(data);
    const auto data_decoded = aw::decode_ids_app_message(to_frame(data_frame));
    check(data_decoded.kind == aw::IdsAppMessageKind::Data && data_decoded.sequence == 42 &&
              data_decoded.stream_id == 7 && data_decoded.topic == "idscredentials" &&
              data_decoded.payload == data.payload && data_decoded.message_uuid == kUuid &&
              (data_decoded.flags & aw::kIdsAppFlagWantsAppAck) != 0,
          "a Data message round-trips");

    // Data with expiry.
    auto expiring = data;
    expiring.flags = static_cast<std::uint8_t>(aw::kIdsAppFlagHasTopic | aw::kIdsAppFlagHasExpiry);
    expiring.has_expiry = true;
    expiring.expiry_seconds = 3600;
    const auto expiry_decoded = aw::decode_ids_app_message(to_frame(aw::encode_ids_app_message(expiring)));
    check(expiry_decoded.has_expiry && expiry_decoded.expiry_seconds == 3600 && expiry_decoded.payload == data.payload,
          "a Data message carries its expiry");

    // Compressed payload: gzip with the flag set decodes and clears the flag.
    auto compressed = data;
    compressed.flags = static_cast<std::uint8_t>(aw::kIdsAppFlagHasTopic | aw::kIdsAppFlagCompressed);
    compressed.payload = gzip_bytes(std::span<const std::uint8_t>(data.payload));
    check(!compressed.payload.empty(), "the gzip fixture was produced");
    const auto compressed_decoded = aw::decode_ids_app_message(to_frame(aw::encode_ids_app_message(compressed)));
    check(compressed_decoded.payload == data.payload && (compressed_decoded.flags & aw::kIdsAppFlagCompressed) == 0,
          "a compressed Data payload decompresses and clears the flag");

    // Protobuf roundtrip.
    aw::IdsAppMessage protobuf;
    protobuf.kind = aw::IdsAppMessageKind::Protobuf;
    protobuf.command = aw::kIdsSocketPairProtobuf;
    protobuf.sequence = 9;
    protobuf.stream_id = 1;
    protobuf.flags = aw::kIdsAppFlagHasTopic;
    protobuf.message_uuid = kUuid;
    protobuf.topic = "location.motion";
    protobuf.protobuf_type = 11;
    protobuf.payload = {9, 8, 7};
    const auto protobuf_decoded = aw::decode_ids_app_message(to_frame(aw::encode_ids_app_message(protobuf)));
    check(protobuf_decoded.kind == aw::IdsAppMessageKind::Protobuf && protobuf_decoded.protobuf_type == 11 &&
              !protobuf_decoded.protobuf_response && protobuf_decoded.payload == protobuf.payload,
          "a Protobuf message round-trips");

    // A non-boolean protobuf response field is rejected on the raw path.
    {
        std::vector<std::uint8_t> body;
        const auto push_u32 = [&body](std::uint32_t value) {
            body.push_back(static_cast<std::uint8_t>(value >> 24U));
            body.push_back(static_cast<std::uint8_t>(value >> 16U));
            body.push_back(static_cast<std::uint8_t>(value >> 8U));
            body.push_back(static_cast<std::uint8_t>(value));
        };
        push_u32(1);              // sequence
        body.push_back(0);        // stream id hi
        body.push_back(1);        // stream id lo
        body.push_back(0);        // flags
        push_u32(0);              // peer response length
        push_u32(36);             // uuid length
        body.insert(body.end(), kUuid.begin(), kUuid.end());
        body.push_back(0);
        body.push_back(5);        // protobuf type
        body.push_back(0);
        body.push_back(2);        // response = 2, invalid
        push_u32(0);              // payload length
        std::vector<std::uint8_t> raw;
        raw.push_back(aw::kIdsSocketPairProtobuf);
        raw.push_back(0);
        raw.push_back(0);
        raw.push_back(0);
        raw.push_back(static_cast<std::uint8_t>(body.size()));
        raw.insert(raw.end(), body.begin(), body.end());
        rejects([&raw] { (void)aw::decode_ids_app_message(to_frame(raw)); },
                "a non-boolean protobuf response is rejected");
    }

    // Ack / expired ack / keep alive.
    check(aw::decode_ids_app_message(to_frame(aw::encode_ids_ack(77, false))).kind == aw::IdsAppMessageKind::Ack &&
              aw::decode_ids_app_message(to_frame(aw::encode_ids_ack(77, false))).sequence == 77,
          "an Ack round-trips");
    check(aw::decode_ids_app_message(to_frame(aw::encode_ids_ack(78, true))).kind == aw::IdsAppMessageKind::ExpiredAck,
          "an expired Ack keeps its command");
    check(aw::decode_ids_app_message(to_frame(aw::encode_ids_keep_alive())).kind == aw::IdsAppMessageKind::KeepAlive,
          "a KeepAlive round-trips");

    // AppAck with and without a topic.
    const auto app_ack = aw::decode_ids_app_message(to_frame(aw::encode_ids_app_ack(5, 7, kUuid, "phonecontinuity")));
    check(app_ack.kind == aw::IdsAppMessageKind::AppAck && app_ack.sequence == 5 && app_ack.stream_id == 7 &&
              app_ack.peer_response_identifier == kUuid && app_ack.topic == "phonecontinuity",
          "an AppAck with a topic round-trips");
    const auto app_ack_bare = aw::decode_ids_app_message(to_frame(aw::encode_ids_app_ack(6, 8, kUuid, "")));
    check(app_ack_bare.topic.empty() && app_ack_bare.peer_response_identifier == kUuid,
          "an AppAck without a topic round-trips");

    // ServiceMap: roundtrip and tolerant field order.
    const auto map_decoded =
        aw::decode_ids_app_message(to_frame(aw::encode_ids_service_map(1, 3, "timesync")));
    check(map_decoded.kind == aw::IdsAppMessageKind::ServiceMap && map_decoded.service_map_reason == 1 &&
              map_decoded.stream_id == 3 && map_decoded.service_map_name == "timesync",
          "a ServiceMap round-trips");
    {
        std::vector<std::uint8_t> body;
        const auto push_tlv = [&body](std::uint8_t field, const std::vector<std::uint8_t>& value) {
            body.push_back(field);
            body.push_back(static_cast<std::uint8_t>(value.size() >> 8U));
            body.push_back(static_cast<std::uint8_t>(value.size()));
            body.insert(body.end(), value.begin(), value.end());
        };
        push_tlv(9, {0xaa, 0xbb});     // unknown field is skipped
        push_tlv(3, {'x', 'y', 'z'});
        push_tlv(2, {0x00, 0x09});
        push_tlv(1, {1});
        std::vector<std::uint8_t> raw = {aw::kIdsSocketPairServiceMap, 0, 0, 0,
                                         static_cast<std::uint8_t>(body.size())};
        raw.insert(raw.end(), body.begin(), body.end());
        const auto tolerant = aw::decode_ids_app_message(to_frame(raw));
        check(tolerant.service_map_name == "xyz" && tolerant.stream_id == 9,
              "a ServiceMap with shuffled/unknown TLVs still decodes");
        rejects([&body] {
            std::vector<std::uint8_t> bad = {aw::kIdsSocketPairServiceMap, 0, 0, 0,
                                             static_cast<std::uint8_t>(body.size() - 4)};
            bad.insert(bad.end(), body.begin(), body.end() - 4);
            (void)aw::decode_ids_app_message(to_frame(bad));
        }, "a ServiceMap without the service TLV is rejected");
    }

    // Fragmentation roundtrip.
    aw::IdsAppMessage large = data;
    large.payload.assign(9000, 0x5a);
    const auto large_frame = aw::encode_ids_app_message(large);
    const auto fragments = aw::fragment_ids_frame(0x11223344U, large_frame);
    check(fragments.size() == 2, "a 9 KB frame splits into two fragments");
    aw::IdsSocketPairFragmentReassembler reassembler;
    const auto first = aw::decode_ids_app_message(to_frame(fragments[0]));
    check(first.kind == aw::IdsAppMessageKind::Fragment && first.fragment_id == 0x11223344U &&
              first.fragment_index == 0 && first.fragment_count == 2,
          "the first fragment decodes");
    check(!reassembler.accept(first).has_value(), "an incomplete assembly yields nothing");
    const auto second = aw::decode_ids_app_message(to_frame(fragments[1]));
    const auto assembled = reassembler.accept(second);
    check(assembled.has_value() && assembled->kind == aw::IdsAppMessageKind::Data &&
              assembled->payload == large.payload && assembled->sequence == 42,
          "the fragmented message reassembles");

    // Fragment count changes are rejected.
    {
        aw::IdsSocketPairFragmentReassembler assembler2;
        auto changed = second;
        changed.fragment_count = 3;
        check(!assembler2.accept(second).has_value(), "the second assembly waits for its partner");
        rejects([&assembler2, &changed] { (void)assembler2.accept(changed); },
                "a changed fragment count is rejected");
    }

    // Nested fragments are forbidden once assembled.
    {
        const auto make_fragment_frame = [](std::uint32_t id, std::uint32_t index, std::uint32_t total,
                                            const std::vector<std::uint8_t>& slice) {
            std::vector<std::uint8_t> body;
            const auto push_u32 = [&body](std::uint32_t value) {
                body.push_back(static_cast<std::uint8_t>(value >> 24U));
                body.push_back(static_cast<std::uint8_t>(value >> 16U));
                body.push_back(static_cast<std::uint8_t>(value >> 8U));
                body.push_back(static_cast<std::uint8_t>(value));
            };
            push_u32(id);
            push_u32(index);
            push_u32(total);
            body.insert(body.end(), slice.begin(), slice.end());
            std::vector<std::uint8_t> raw = {aw::kIdsSocketPairFragment, 0, 0, 0,
                                             static_cast<std::uint8_t>(body.size())};
            raw.insert(raw.end(), body.begin(), body.end());
            return raw;
        };
        const auto inner = make_fragment_frame(1, 0, 1, {});
        const auto wrapper = make_fragment_frame(2, 0, 1, inner);
        aw::IdsSocketPairFragmentReassembler assembler3;
        rejects([&assembler3, &wrapper] {
            (void)assembler3.accept(aw::decode_ids_app_message(to_frame(wrapper)));
        }, "a nested fragment is rejected on completion");
    }

    // Service-map state: three inline occurrences earn one advertisement.
    aw::IdsServiceMapState map_state;
    aw::IdsAppMessage inline_msg = data;
    inline_msg.topic = "svc";
    inline_msg.stream_id = 7;
    const auto route1 = map_state.accept_incoming(inline_msg, "");
    const auto route2 = map_state.accept_incoming(inline_msg, "");
    const auto route3 = map_state.accept_incoming(inline_msg, "");
    check(route1.service_name == "svc" && !route1.advertisement.has_value() &&
              !route2.advertisement.has_value() && route3.advertisement.has_value() &&
              route3.advertisement->reason == 1 && route3.advertisement->stream_id == 1 &&
              route3.advertisement->service_name == "svc",
          "the third inline topic earns one ServiceMap advertisement");
    const auto outgoing = map_state.route_outgoing("svc");
    check(outgoing.stream_id == 7 && !outgoing.include_topic, "the learned outgoing route omits the topic");
    const auto fresh_route = map_state.route_outgoing("other");
    check(fresh_route.include_topic && fresh_route.stream_id == 2, "an unknown outgoing route includes the topic");

    // ServiceMap frames register the peer's numeric IDs.
    aw::IdsAppMessage map_message;
    map_message.kind = aw::IdsAppMessageKind::ServiceMap;
    map_message.service_map_reason = 1;
    map_message.stream_id = 9;
    map_message.service_map_name = "pushproxy";
    map_state.accept_service_map(map_message);
    check(map_state.route_outgoing("pushproxy").stream_id == 9, "a peer ServiceMap route is learned");

    // Topic-less messages resolve through the incoming map or the fallback.
    aw::IdsAppMessage bare = data;
    bare.topic.clear();
    bare.flags = 0;
    bare.stream_id = 1;  // our advertised incoming ID for "svc"
    check(map_state.accept_incoming(bare, "").service_name == "svc", "a topic-less message resolves by stream ID");
    bare.stream_id = 321;
    check(map_state.accept_incoming(bare, "fallback").service_name == "fallback",
          "an unknown topic-less message uses the fallback");
    bare.stream_id = 322;
    check(map_state.accept_incoming(bare, "fallback").service_name == "fallback",
          "a new unknown stream_id updates the fallback service mapping");
    check(map_state.accept_incoming(bare, "").service_name == "fallback",
          "the updated fallback stream_id resolves subsequent topic-less messages");
    check(map_state.local_mapping_count() >= 3, "the local mappings accumulated");

    // Application message allocator: sequences from zero, uppercase UUIDv4.
    aw::IdsAppMessageAllocator allocator;
    const auto ack1 = allocator.next_app_ack_for_identifier(kUuid);
    const auto ack2 = allocator.next_app_ack_for_identifier(kUuid);
    bool uppercase = true;
    for (const char character : ack1.message_uuid) {
        if (character >= 'a' && character <= 'z') uppercase = false;
    }
    check(ack1.sequence == 0 && ack2.sequence == 1 && ack1.peer_response_identifier == kUuid,
          "the allocator issues sequences from zero and echoes the identifier");
    check(uppercase && aw::is_canonical_uuid(ack1.message_uuid) && ack1.message_uuid[14] == '4' &&
              (ack1.message_uuid[19] == '8' || ack1.message_uuid[19] == '9' ||
               ack1.message_uuid[19] == 'A' || ack1.message_uuid[19] == 'B'),
          "the allocator UUID is an uppercase v4");

    // Unknown commands surface with a hex prefix.
    const std::vector<std::uint8_t> unknown_raw = {0x30, 0, 0, 0, 2, 0xde, 0xad};
    const auto unknown = aw::decode_ids_app_message(to_frame(unknown_raw));
    check(unknown.kind == aw::IdsAppMessageKind::Unknown && unknown.command == 0x30 &&
              unknown.unknown_body_hex_prefix == "dead",
          "an unknown command surfaces with its body prefix");

    if (failures == 0) std::cout << "ids socket-pair messages ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
