cmake_minimum_required(VERSION 3.20)
project(awactiwow VERSION 0.1.0 LANGUAGES CXX)

# The release version comes from git describe so builds are traceable.
execute_process(
    COMMAND git describe --tags --always --dirty
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    OUTPUT_VARIABLE AW_GIT_VERSION
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
    RESULT_VARIABLE AW_GIT_VERSION_RESULT)
if(NOT AW_GIT_VERSION_RESULT EQUAL 0 OR AW_GIT_VERSION STREQUAL "")
    set(AW_GIT_VERSION "unknown")
endif()
string(REGEX REPLACE "^v" "" AW_VERSION "${AW_GIT_VERSION}")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(AW_ENABLE_SANITIZERS "Enable address and undefined-behaviour sanitizers" OFF)
option(AW_WERROR "Treat compiler warnings as errors" ON)
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto SSL)
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)

add_library(aw_protocol STATIC src/advertisement.cpp src/framing.cpp src/network_relay.cpp src/oob.cpp src/hci.cpp src/hci_packet.cpp src/smp.cpp src/ike.cpp src/ordinary_ike.cpp src/ordinary_esp.cpp src/ipv6_tcp.cpp src/ipv6_tcp_stream.cpp src/ids_control.cpp src/ids_account.cpp src/app_store_accounts.cpp src/bplist.cpp src/activation_archive.cpp src/activation_canonical.cpp src/json_value.cpp src/encrypted_key_id.cpp src/crypto.cpp src/ike_keys.cpp src/ertm_session.cpp src/ike_fragments.cpp src/ike_protected.cpp src/mlkem.cpp src/mlkem768.cpp src/smp_crypto.cpp src/spake2.cpp src/smp_p256.cpp src/acl.cpp src/ike_profile.cpp src/ike_auth.cpp src/ike_channel.cpp src/ike_pin.cpp src/uike_stream.cpp src/ike_control.cpp src/ike_pin_session.cpp src/ike_pairing_engine.cpp src/smp_session.cpp src/bond_record.cpp src/bond_store.cpp src/pairing_record.cpp src/link_encryption.cpp src/h4_link.cpp src/h4_smp.cpp src/pbbridge.cpp src/activation_page.cpp src/ids_envelope.cpp src/registry_class_d.cpp src/registry_properties.cpp src/setup_cursor.cpp src/inner_addresses.cpp src/relay_pairing.cpp src/pairing_notify.cpp src/nw_service_connector.cpp src/nwsc_handshake.cpp src/activation_form.cpp src/setup_steps.cpp src/nr_link_prelude.cpp src/nr_link_session.cpp src/nr_link_bootstrap.cpp src/link_director.cpp src/ids_socket_pair.cpp src/ids_socket_pair_messages.cpp src/ids_device_info.cpp src/nano_setup.cpp src/nano_registry_data.cpp src/activation_proxy.cpp src/paired_sync.cpp src/locale_archive.cpp src/timesync.cpp src/ids_policy.cpp)
target_include_directories(aw_protocol PUBLIC include)
target_compile_features(aw_protocol PUBLIC cxx_std_20)
target_link_libraries(aw_protocol PUBLIC OpenSSL::Crypto OpenSSL::SSL ZLIB::ZLIB)

if(APPLE)
    enable_language(OBJCXX)
    add_library(aw_discovery STATIC src/platform/discovery_macos.mm)
    set_target_properties(aw_discovery PROPERTIES OBJCXX_STANDARD 20 OBJCXX_STANDARD_REQUIRED ON)
    target_compile_options(aw_discovery PRIVATE -fobjc-arc)
    find_library(COREBLUETOOTH_FRAMEWORK CoreBluetooth REQUIRED)
    find_library(FOUNDATION_FRAMEWORK Foundation REQUIRED)
    target_link_libraries(aw_discovery PRIVATE ${COREBLUETOOTH_FRAMEWORK} ${FOUNDATION_FRAMEWORK})
    add_library(aw_host STATIC src/platform/mac_transport_macos.mm)
    set_target_properties(aw_host PROPERTIES OBJCXX_STANDARD 20 OBJCXX_STANDARD_REQUIRED ON)
    find_library(IOKIT_FRAMEWORK IOKit REQUIRED)
    find_library(COREFOUNDATION_FRAMEWORK CoreFoundation REQUIRED)
    target_link_libraries(aw_host PUBLIC aw_protocol ${IOKIT_FRAMEWORK} ${COREFOUNDATION_FRAMEWORK})
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(DBUS REQUIRED IMPORTED_TARGET dbus-1)
    add_library(aw_discovery STATIC src/platform/discovery_linux.cpp)
    target_link_libraries(aw_discovery PRIVATE PkgConfig::DBUS)
    add_library(aw_hci_linux STATIC src/platform/hci_linux.cpp)
    target_include_directories(aw_hci_linux PUBLIC include)
    target_link_libraries(aw_hci_linux PUBLIC aw_protocol)
    add_library(aw_host STATIC src/platform/mac_transport_stub.cpp)
    target_link_libraries(aw_host PUBLIC aw_protocol)
else()
    message(FATAL_ERROR "Only macOS and Linux are supported")
endif()
target_include_directories(aw_discovery PUBLIC include)
target_include_directories(aw_host PUBLIC include)
target_compile_features(aw_discovery PUBLIC cxx_std_20)
target_compile_features(aw_host PUBLIC cxx_std_20)

add_executable(awactiwow
    src/cli/main.cpp
    src/cli/control_link.cpp
    src/cli/log_mirror.cpp
    src/cli/cli_utils.cpp)
target_include_directories(awactiwow PRIVATE src)
target_link_libraries(awactiwow PRIVATE aw_protocol aw_discovery aw_host Threads::Threads)
if(TARGET aw_hci_linux)
    target_sources(awactiwow PRIVATE
        src/cli/linux_hci_helpers.cpp
        src/cli/session_probe.cpp)
    target_link_libraries(awactiwow PRIVATE aw_hci_linux)
endif()
target_compile_definitions(awactiwow PRIVATE AW_VERSION="${AW_VERSION}")
if(APPLE)
    # Embed the privacy description in the executable's Info.plist Mach-O
    # section, so the CLI has a Bluetooth usage string without an app bundle.
    target_link_options(awactiwow PRIVATE
        "LINKER:-sectcreate,__TEXT,__info_plist,${CMAKE_CURRENT_SOURCE_DIR}/src/platform/Info.plist")
endif()

function(aw_warnings target)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        if(AW_WERROR)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            # GCC's dangling-reference fires on every reference returned by a
            # lookup helper and bound to a const local, even when the
            # referenced object outlives the binding (GCC bug 108039 class).
            # GCC 14 at -O3 also emits spurious -Wfree-nonheap-object on
            # libstdc++ std::vector::reserve() + push_back() (GCC PR 115274).
            target_compile_options(${target} PRIVATE -Wno-dangling-reference -Wno-free-nonheap-object)
        endif()
        if(AW_ENABLE_SANITIZERS)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${target} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endfunction()
aw_warnings(aw_protocol)
aw_warnings(aw_discovery)
aw_warnings(aw_host)
aw_warnings(awactiwow)
if(TARGET aw_hci_linux)
    aw_warnings(aw_hci_linux)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(advertisement_test tests/advertisement_test.cpp)
    target_link_libraries(advertisement_test PRIVATE aw_protocol)
    aw_warnings(advertisement_test)
    add_test(NAME advertisement COMMAND advertisement_test)

    add_executable(framing_test tests/framing_test.cpp)
    target_link_libraries(framing_test PRIVATE aw_protocol)
    aw_warnings(framing_test)
    add_test(NAME framing COMMAND framing_test)

    add_executable(oob_test tests/oob_test.cpp)
    target_link_libraries(oob_test PRIVATE aw_protocol)
    aw_warnings(oob_test)
    add_test(NAME oob COMMAND oob_test)

    add_executable(hci_test tests/hci_test.cpp)
    target_link_libraries(hci_test PRIVATE aw_protocol)
    aw_warnings(hci_test)
    add_test(NAME hci COMMAND hci_test)

    add_executable(hci_packet_test tests/hci_packet_test.cpp)
    target_link_libraries(hci_packet_test PRIVATE aw_protocol)
    aw_warnings(hci_packet_test)
    add_test(NAME hci_packet COMMAND hci_packet_test)

    foreach(component IN ITEMS ike ordinary_ike ordinary_esp ordinary_session ipv6_tcp ipv6_tcp_stream ids_control ids_account bplist activation_archive activation_canonical json_value encrypted_key_id smp crypto ike_keys ertm_session fakewatch_session network_relay ike_fragments ike_protected mlkem smp_crypto spake2 smp_p256 acl ike_profile ike_auth ike_channel ike_pin uike_stream ike_pipeline ike_control ike_pin_session ike_pairing_engine pairing_notify smp_session inner_addresses bond_record bond_store pairing_record link_encryption h4_link h4_smp pbbridge activation_page ids_envelope registry_class_d registry_properties setup_cursor activation_form setup_steps nr_link_prelude nr_link_session nr_link_bootstrap link_director nw_service_connector nwsc_handshake ids_socket_pair ids_socket_pair_messages ids_device_info nano_setup fakewatch_nano activation_proxy paired_sync locale_archive timesync ids_policy app_store_accounts app_store_budget)
        add_executable(${component}_test tests/${component}_test.cpp)
        target_link_libraries(${component}_test PRIVATE aw_protocol)
        if(component STREQUAL "mlkem" OR component STREQUAL "activation_archive" OR component STREQUAL "activation_canonical" OR component STREQUAL "ordinary_session" OR component STREQUAL "app_store_accounts")
            if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
                message(FATAL_ERROR "Required offline test fixtures are missing; restore tests/fixtures before configuring")
            endif()
            target_compile_definitions(${component}_test PRIVATE AW_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
        endif()
        aw_warnings(${component}_test)
        add_test(NAME ${component} COMMAND ${component}_test)
    endforeach()

    if(APPLE)
        add_executable(macos_discovery_test tests/macos_discovery_test.mm)
        set_target_properties(macos_discovery_test PROPERTIES OBJCXX_STANDARD 20 OBJCXX_STANDARD_REQUIRED ON)
        target_include_directories(macos_discovery_test PRIVATE include)
        target_compile_options(macos_discovery_test PRIVATE -fobjc-arc)
        target_link_libraries(macos_discovery_test PRIVATE ${COREBLUETOOTH_FRAMEWORK} ${FOUNDATION_FRAMEWORK})
        aw_warnings(macos_discovery_test)
        add_test(NAME macos_discovery COMMAND macos_discovery_test)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(hci_transport_linux_test tests/hci_transport_linux_test.cpp)
        target_link_libraries(hci_transport_linux_test PRIVATE aw_hci_linux)
        aw_warnings(hci_transport_linux_test)
        add_test(NAME hci_transport_linux COMMAND hci_transport_linux_test)

        add_executable(linux_discovery_test tests/linux_discovery_test.cpp)
        target_include_directories(linux_discovery_test PRIVATE include)
        target_link_libraries(linux_discovery_test PRIVATE PkgConfig::DBUS)
        aw_warnings(linux_discovery_test)
        add_test(NAME linux_discovery COMMAND linux_discovery_test)

        find_program(DBUS_RUN_SESSION dbus-run-session REQUIRED)
        find_package(Threads REQUIRED)
        add_executable(linux_bluez_integration tests/linux_bluez_integration.cpp)
        target_link_libraries(linux_bluez_integration PRIVATE aw_protocol aw_discovery PkgConfig::DBUS Threads::Threads)
        aw_warnings(linux_bluez_integration)
        add_test(NAME linux_bluez_integration COMMAND ${DBUS_RUN_SESSION} -- $<TARGET_FILE:linux_bluez_integration>)
        set_tests_properties(linux_bluez_integration PROPERTIES TIMEOUT 12)
    endif()

    add_executable(mac_transport_test tests/mac_transport_test.cpp)
    target_link_libraries(mac_transport_test PRIVATE aw_host)
    aw_warnings(mac_transport_test)
    add_test(NAME mac_transport COMMAND mac_transport_test)

    add_executable(control_link_test tests/control_link_test.cpp src/cli/control_link.cpp src/cli/cli_utils.cpp)
    target_include_directories(control_link_test PRIVATE src)
    target_link_libraries(control_link_test PRIVATE aw_protocol aw_discovery aw_host)
    if(TARGET aw_hci_linux)
        target_link_libraries(control_link_test PRIVATE aw_hci_linux)
    endif()
    aw_warnings(control_link_test)
    add_test(NAME control_link COMMAND control_link_test)

    find_package(Threads REQUIRED)
    add_test(NAME cli_status COMMAND awactiwow status)
    set_tests_properties(cli_status PROPERTIES
        PASS_REGULAR_EXPRESSION "Pairing and activation: verified")
    add_test(NAME cli_status_live_scope COMMAND awactiwow status)
    set_tests_properties(cli_status_live_scope PROPERTIES
        PASS_REGULAR_EXPRESSION "Persistent reconnect and App Store account sync/sign-in: verified")
    add_test(NAME cli_status_no_control_link COMMAND awactiwow status)
    set_tests_properties(cli_status_no_control_link PROPERTIES
        PASS_REGULAR_EXPRESSION "Native notifications: verified"
        FAIL_REGULAR_EXPRESSION "CONTROL LINK")
    add_test(NAME cli_help_no_control_link COMMAND awactiwow --help)
    set_tests_properties(cli_help_no_control_link PROPERTIES
        PASS_REGULAR_EXPRESSION "awactiwow"
        FAIL_REGULAR_EXPRESSION "CONTROL LINK")
    add_test(NAME cli_log_mirror COMMAND sh -c
        "log=\"$1\"; out=\"$1.stdout\"; bin=\"$2\"; rm -f \"$log\" \"$out\"; \"$bin\" --log-file \"$log\" status > \"$out\" && grep -q 'Native notifications: verified' \"$out\" && cmp -s \"$out\" \"$log\" && ls -l \"$log\" | grep -q '^-rw-------' && rc=0 || rc=1; rm -f \"$log\" \"$out\"; exit $rc"
        -- "${CMAKE_CURRENT_BINARY_DIR}/cli_log_mirror_test.log" "$<TARGET_FILE:awactiwow>")
    add_test(NAME cli_synthetic_beacon COMMAND awactiwow decode-fe25 06208000000064392000d01000)
    set_tests_properties(cli_synthetic_beacon PROPERTIES PASS_REGULAR_EXPRESSION "Watch7,18 watchOS=26.2.0")
    add_test(NAME cli_invalid_beacon COMMAND awactiwow decode-fe25 0620)
    set_tests_properties(cli_invalid_beacon PROPERTIES WILL_FAIL TRUE)
    add_test(NAME cli_invalid_hex COMMAND awactiwow decode-fe25 0z)
    set_tests_properties(cli_invalid_hex PROPERTIES WILL_FAIL TRUE)
    add_test(NAME cli_bad_scan_duration COMMAND awactiwow scan --seconds 0)
    set_tests_properties(cli_bad_scan_duration PROPERTIES WILL_FAIL TRUE)
endif()

# Release packaging: a reproducible source tarball (cpack -G TGZ).
set(CPACK_PACKAGE_NAME "awactiwow")
set(CPACK_PACKAGE_VERSION "${AW_VERSION}")
set(CPACK_PACKAGE_VENDOR "awactiwow")
set(CPACK_SOURCE_GENERATOR "TGZ")
set(CPACK_SOURCE_IGNORE_FILES "/build.*;/\\.git;/\\.github;/.*/\\.DS_Store")
include(CPack)
