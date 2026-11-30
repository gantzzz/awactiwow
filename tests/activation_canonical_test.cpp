#include "aw/activation_canonical.hpp"
#include "aw/bplist.hpp"

#include <cstdio>
#include <string>
#include <vector>

#ifndef AW_TEST_FIXTURE_DIR
#define AW_TEST_FIXTURE_DIR "."
#endif

namespace {

void check(bool condition, const char* message) {
    if (!condition) {
        std::fputs(message, stderr);
        std::exit(1);
    }
}

std::vector<std::uint8_t> read_fixture(const std::string& name) {
    const std::string path = std::string(AW_TEST_FIXTURE_DIR) + "/" + name;
    FILE* file = std::fopen(path.c_str(), "rb");
    check(file != nullptr, "fixture is missing");
    std::vector<std::uint8_t> bytes;
    int value = 0;
    while ((value = std::fgetc(file)) != EOF) bytes.push_back(static_cast<std::uint8_t>(value));
    std::fclose(file);
    return bytes;
}

bool has_key(const aw::BplistValue& dictionary, const std::string& key) {
    for (const auto& entry : dictionary.dictionary) {
        if (entry.key == key) return true;
    }
    return false;
}

}  // namespace

void test_bplist_canonical() {
    const auto wire = read_fixture("activation-resolved-body-synthetic.bin");
    const auto reference = read_fixture("activation-record-synthetic-canonical.bplist");
    check(wire.size() > reference.size(), "the wire body is larger than the canonical record");
    const auto result = aw::canonicalize_activation_response(wire, "bplist");
    check(result.changed && result.variant == "bplist" && result.input_length == wire.size(),
          "the bplist variant rewrites the container");
    check(result.body == reference, "the rewritten container is byte-exact against the python canonical form");
}

void test_xml_round_trip() {
    const auto wire = read_fixture("activation-resolved-body-synthetic.bin");
    const auto reference = read_fixture("activation-record-synthetic-canonical.bplist");
    const auto result = aw::canonicalize_activation_response(wire, "xml");
    check(result.changed, "the xml variant rewrites the container");
    const std::string xml(result.body.begin(), result.body.end());
    check(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                          "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\""
                          " \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                          "<plist version=\"1.0\">\n<dict>\n"),
          "the xml form starts with the Apple header");
    check(xml.ends_with("</dict>\n</plist>\n"), "the xml form ends with the plist close");
    check(xml.find("\t<key>ActivationRecord</key>\n") != std::string::npos, "the record key is present");
    check(xml.find("\t\t<key>unbrick</key>\n\t\t<true/>\n") != std::string::npos, "the unbrick flag survives");
    const auto reparsed = aw::canonicalize_activation_response(result.body, "bplist");
    check(reparsed.changed && reparsed.body == reference, "the xml round-trip lands on the canonical binary");
}

void test_record_variants() {
    const auto wire = read_fixture("activation-resolved-body-synthetic.bin");
    const auto reference = read_fixture("activation-record-synthetic-inner.bplist");
    check(reference.size() > 4096, "the inner record reference is a full record");
    const auto result = aw::canonicalize_activation_response(wire, "record-bplist");
    check(result.changed && result.body == reference, "the bare record matches the inner reference");

    const auto decoded = aw::decode_bplist(result.body);
    check(has_key(decoded, "AccountToken") && has_key(decoded, "AccountTokenSignature") &&
              has_key(decoded, "DeviceCertificate") && !has_key(decoded, "ActivationRecord"),
          "the bare record carries the activation material on top level");

    const auto stripped = aw::canonicalize_activation_response(wire, "record-noudc-bplist");
    check(stripped.changed, "the noudc variant rewrites the container");
    const auto record = aw::decode_bplist(stripped.body);
    check(!has_key(record, "UniqueDeviceCertificate") && has_key(record, "AccountToken") &&
              has_key(record, "AccountTokenSignature") && has_key(record, "DeviceCertificate") &&
              has_key(record, "unbrick") && record.dictionary.size() == 7,
          "the noudc record strips exactly the session certificate");
}

void test_passthrough() {
    const auto wire = read_fixture("activation-resolved-body-synthetic.bin");
    const auto raw = aw::canonicalize_activation_response(wire, "raw");
    check(!raw.changed && raw.body == wire, "the raw variant forwards signed bytes untouched");

    const auto buddyml = read_fixture("activation-buddyml-retry-synthetic.bin");
    const auto page = aw::canonicalize_activation_response(buddyml, "bplist");
    check(!page.changed && page.body == buddyml, "a BuddyML retry page passes through");

    check(!aw::canonicalize_activation_response({}, "bplist").changed, "an empty body passes through");
    const auto fake = std::vector<std::uint8_t>({'b', 'p', 'l', 'i', 's', 't', '0', '0', '-', 'f', 'a', 'k', 'e'});
    check(!aw::canonicalize_activation_response(fake, "bplist").changed, "binary garbage passes through");
    const std::string other = "<plist><dict><key>Other</key><true/></dict></plist>";
    const auto no_record = aw::canonicalize_activation_response(
        std::vector<std::uint8_t>(other.begin(), other.end()), "bplist");
    check(!no_record.changed, "a container without the record key passes through");
}

int main() {
    test_bplist_canonical();
    test_xml_round_trip();
    test_record_variants();
    test_passthrough();
    std::puts("activation canonical ok");
    return 0;
}
