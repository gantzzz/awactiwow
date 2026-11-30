#include "aw/activation_form.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

std::string text(const std::vector<std::uint8_t>& bytes) { return {bytes.begin(), bytes.end()}; }
}  // namespace

int main() {
    const aw::ActivationFormField fields[] = {{"login", "owner@example.com"}, {"password", "s3cret+pw"}};
    const auto submit = text(aw::activation_submit_body("QUJDREVGRw==", fields));
    check(submit.find("activation-info-base64=QUJDREVGRw%3D%3D") != std::string::npos, "echo is encoded once");
    check(submit.find("activation-info=") == std::string::npos, "decoded info is absent");
    check(submit.find("login=owner%40example.com") != std::string::npos, "login is encoded");
    check(submit.find("password=s3cret%2Bpw") != std::string::npos, "password is encoded");

    check(text(aw::activation_retry_body("QUJDREVGRw==")) == "activation-info=ABCDEFG", "retry sends decoded info");

    bool rejected = false;
    try {
        const auto unused = aw::activation_retry_body("not base64");
        (void)unused;
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "bad echo is rejected");
    bool padded = false;
    try {
        const auto unused = aw::activation_retry_body("QQ==AAAA");
        (void)unused;
    } catch (const std::invalid_argument&) {
        padded = true;
    }
    check(padded, "padding in the middle is rejected");
    bool dirty = false;
    try {
        const aw::ActivationFormField both[] = {{"activation-info-base64", "again"}};
        const auto unused = aw::activation_submit_body("QUJDREVGRw==", both);
        (void)unused;
    } catch (const std::invalid_argument&) {
        dirty = true;
    }
    check(dirty, "a second activation-info field is rejected");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "activation form ok\n";
    return 0;
}
