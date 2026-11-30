// One-off verification tool: dumps a synthetic app-store account request for
// native NSKeyedArchiver validation. The username is an invented test value;
// nothing here reads or prints real account data.
#include "aw/app_store_accounts.hpp"

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: appstore_dump <fetch|idms|itunes> <out-path>\n");
        return 2;
    }
    const std::string mode = argv[1];
    const std::string path = argv[2];
    const std::string uuid = "01234567-89AB-CDEF-0123-456789ABCDEF";
    std::vector<std::uint8_t> payload;
    if (mode == "fetch") {
        payload = aw::encode_app_store_account_fetch(uuid);
    } else if (mode == "idms") {
        payload = aw::encode_app_store_account_add(aw::AppStoreAccountKind::idms,
                                                   "verify@example.test", uuid);
    } else if (mode == "itunes") {
        payload = aw::encode_app_store_account_add(aw::AppStoreAccountKind::itunes_store,
                                                   "verify@example.test", uuid);
    } else {
        std::fprintf(stderr, "unknown mode\n");
        return 2;
    }
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(payload.data()),
              static_cast<std::streamsize>(payload.size()));
    out.close();
    std::printf("wrote %zu bytes\n", payload.size());
    return 0;
}
