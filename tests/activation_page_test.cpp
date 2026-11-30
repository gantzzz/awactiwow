#include "aw/activation_page.hpp"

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

std::span<const std::uint8_t> bytes(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

const std::string_view kForm =
    "<xmlui style=\"setupAssistant\">\n"
    "<page name=\"FMIPLockChallenge\">\n"
    "    <navigationBar align=\"center\" title=\"Apple Watch Locked to Owner\">\n"
    "        <linkBarItem id=\"cancel\" url=\"/cancel\" position=\"left\" label=\"Cancel\" httpMethod=\"POST\"/>\n"
    "        <linkBarItem id=\"next\" url=\"/deviceservices/deviceActivation\" "
    "position=\"right\" label=\"Next\" httpMethod=\"POST\" />\n"
    "    </navigationBar>\n"
    "    <tableView>\n"
    "        <section><htmlHeader><![CDATA[ <body>"
    "<div class=\"bold\">l\u2022\u2022\u2022\u2022\u2022@example.com</div>"
    "</body> ]]></htmlHeader></section>\n"
    "        <section>\n"
    "            <editableTextRow id=\"login\" keyboardType=\"email\" value=\"\"/>\n"
    "            <editableTextRow id=\"password\" secure=\"true\"/>\n"
    "        </section>\n"
    "    </tableView>\n"
    "</page>\n"
    "<serverInfo activation-info-base64=\"QUJDREVGRw==\">\n"
    "</serverInfo>\n"
    "</xmlui>\n";

const std::string_view kRetry =
    "<xmlui><page><navigationBar title=\"Verification Failed\" hidesBackButton=\"false\"/>"
    "<tableView><section footer=\"Please retry activation.\"/><section>"
    "<buttonRow align=\"center\" label=\"Try Again\" name=\"tryAgain\"/>"
    "</section></tableView></page></xmlui>";

const std::string_view kAlert =
    "<xmlui style=\"setupAssistant\"><alert title = \"Apple Account disabled\" "
    "message=\"Your account has been disabled for security reasons. To enable your account, "
    "reset your password at account.apple.com.\">\n"
    "    <cancelButton>OK</cancelButton>\n"
    "</alert></xmlui>";
}  // namespace

int main() {
    check(aw::is_activation_challenge_page(bytes(kForm)), "form is buddyml");
    check(aw::is_activation_challenge_page(bytes(kRetry)), "retry is buddyml");
    check(aw::is_activation_challenge_page(bytes(kAlert)), "alert is buddyml");
    check(!aw::is_activation_challenge_page({}), "empty is not buddyml");
    check(!aw::is_activation_challenge_page(bytes("<?xml version=\"1.0\"?><plist><dict/></plist>")),
          "plist is not buddyml");

    const auto form = aw::classify_activation_page(bytes(kForm));
    check(form.kind == aw::ActivationPageKind::form, "form kind");
    check(form.page_name == "FMIPLockChallenge", "form page");
    check(form.masked_account == "l\u2022\u2022\u2022\u2022\u2022@example.com", "masked account");
    check(form.activation_info_base64 == "QUJDREVGRw==", "activation echo");
    check(form.submit_url == "/deviceservices/deviceActivation", "submit path");
    check(form.fields.size() == 2 && form.fields[0] == "login" && form.fields[1] == "password", "form fields");

    const auto retry = aw::classify_activation_page(bytes(kRetry));
    check(retry.kind == aw::ActivationPageKind::retry, "retry kind");
    check(retry.title == "Verification Failed", "retry title");
    check(retry.message == "Please retry activation.", "retry message");

    const auto alert = aw::classify_activation_page(bytes(kAlert));
    check(alert.kind == aw::ActivationPageKind::alert, "alert kind");
    check(alert.title == "Apple Account disabled", "alert title");
    check(alert.message && alert.message->find("account.apple.com") != std::string::npos, "alert message");

    const std::vector<std::uint8_t> signed_body{'<', 'p', 'l', 'i', 's', 't', ' ', 'A', 0x00, 0xff};
    check(aw::activation_delivery_body(signed_body) == signed_body, "signed body is unchanged");
    check(aw::activation_delivery_body(bytes(kRetry)) ==
              std::vector<std::uint8_t>(bytes(kRetry).begin(), bytes(kRetry).end()),
          "buddyml is not rewritten");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "activation page ok\n";
    return 0;
}
