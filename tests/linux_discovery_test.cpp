// Compile the platform implementation in this offline harness to exercise its
// private D-Bus decoders without connecting to a bus or a Bluetooth adapter.
#include "../src/platform/discovery_linux.cpp"

#include <cstdlib>
#include <iostream>

namespace {

int failures = 0;
void check(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

void open(DBusMessageIter& parent, int type, const char* signature, DBusMessageIter& child) {
    if (!dbus_message_iter_open_container(&parent, type, signature, &child)) {
        throw std::runtime_error("cannot construct test D-Bus message");
    }
}
void close(DBusMessageIter& parent, DBusMessageIter& child) {
    if (!dbus_message_iter_close_container(&parent, &child)) {
        throw std::runtime_error("cannot close test D-Bus container");
    }
}
void basic(DBusMessageIter& iter, int type, const void* value) {
    if (!dbus_message_iter_append_basic(&iter, type, value)) {
        throw std::runtime_error("cannot append test D-Bus value");
    }
}

void append_device_properties(DBusMessageIter& parent) {
    DBusMessageIter properties, property, variant, dictionary, service, byte_variant, bytes;
    open(parent, DBUS_TYPE_ARRAY, "{sv}", properties);
    open(properties, DBUS_TYPE_DICT_ENTRY, nullptr, property);
    const char* data_name = "ServiceData";
    basic(property, DBUS_TYPE_STRING, &data_name);
    open(property, DBUS_TYPE_VARIANT, "a{sv}", variant);
    open(variant, DBUS_TYPE_ARRAY, "{sv}", dictionary);
    open(dictionary, DBUS_TYPE_DICT_ENTRY, nullptr, service);
    const char* uuid = "0000fe25-0000-1000-8000-00805f9b34fb";
    basic(service, DBUS_TYPE_STRING, &uuid);
    open(service, DBUS_TYPE_VARIANT, "ay", byte_variant);
    open(byte_variant, DBUS_TYPE_ARRAY, "y", bytes);
    const unsigned char sample[] = {0x06, 0x20, 0x80, 0, 0, 0, 0x64, 0x39, 0x20, 0, 0xd0, 0x10, 0};
    for (const auto& byte : sample) {
        basic(bytes, DBUS_TYPE_BYTE, &byte);
    }
    close(byte_variant, bytes);
    close(service, byte_variant);
    close(dictionary, service);
    close(variant, dictionary);
    close(property, variant);
    close(properties, property);

    open(properties, DBUS_TYPE_DICT_ENTRY, nullptr, property);
    const char* rssi_name = "RSSI";
    basic(property, DBUS_TYPE_STRING, &rssi_name);
    open(property, DBUS_TYPE_VARIANT, "n", variant);
    const dbus_int16_t strength = -61;
    basic(variant, DBUS_TYPE_INT16, &strength);
    close(property, variant);
    close(properties, property);
    close(parent, properties);
}

aw::Message properties_signal(const char* path) {
    aw::Message signal{dbus_message_new_signal(path, "org.freedesktop.DBus.Properties", "PropertiesChanged")};
    if (!signal) {
        throw std::runtime_error("cannot create test signal");
    }
    DBusMessageIter root, invalidated;
    dbus_message_iter_init_append(signal.get(), &root);
    const char* interface = "org.bluez.Device1";
    basic(root, DBUS_TYPE_STRING, &interface);
    append_device_properties(root);
    open(root, DBUS_TYPE_ARRAY, "s", invalidated);
    close(root, invalidated);
    return signal;
}

aw::Message interfaces_signal(const char* path) {
    aw::Message signal{dbus_message_new_signal("/", "org.freedesktop.DBus.ObjectManager", "InterfacesAdded")};
    if (!signal) {
        throw std::runtime_error("cannot create test signal");
    }
    DBusMessageIter root, interfaces, iface;
    dbus_message_iter_init_append(signal.get(), &root);
    basic(root, DBUS_TYPE_OBJECT_PATH, &path);
    open(root, DBUS_TYPE_ARRAY, "{sa{sv}}", interfaces);
    open(interfaces, DBUS_TYPE_DICT_ENTRY, nullptr, iface);
    const char* interface = "org.bluez.Device1";
    basic(iface, DBUS_TYPE_STRING, &interface);
    append_device_properties(iface);
    close(interfaces, iface);
    close(root, interfaces);
    return signal;
}

aw::Message managed_objects() {
    aw::Message call{dbus_message_new_method_call("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects")};
    dbus_message_set_serial(call.get(), 1);
    aw::Message reply{dbus_message_new_method_return(call.get())};
    DBusMessageIter root, objects;
    dbus_message_iter_init_append(reply.get(), &root);
    open(root, DBUS_TYPE_ARRAY, "{oa{sa{sv}}}", objects);
    for (const char* path : {"/org/bluez/hci1", "/org/bluez/hci0"}) {
        DBusMessageIter object, interfaces, iface, properties;
        open(objects, DBUS_TYPE_DICT_ENTRY, nullptr, object);
        basic(object, DBUS_TYPE_OBJECT_PATH, &path);
        open(object, DBUS_TYPE_ARRAY, "{sa{sv}}", interfaces);
        open(interfaces, DBUS_TYPE_DICT_ENTRY, nullptr, iface);
        const char* interface = "org.bluez.Adapter1";
        basic(iface, DBUS_TYPE_STRING, &interface);
        open(iface, DBUS_TYPE_ARRAY, "{sv}", properties);
        close(iface, properties);
        close(interfaces, iface);
        close(object, interfaces);
        close(objects, object);
    }
    close(root, objects);
    return reply;
}

}  // namespace

int main() {
    constexpr const char* adapter = "/org/bluez/hci0";
    constexpr const char* path = "/org/bluez/hci0/dev_01_02_03_04_05_06";
    aw::DeviceMap devices;
    auto changed = properties_signal(path);
    aw::process_signal(changed.get(), adapter, devices);
    check(devices.size() == 1, "PropertiesChanged is keyed by message path");
    const auto& device = devices.at(path);
    check(device.id == path && device.has_setup_beacon, "FE25 service detected");
    check(device.has_rssi && device.rssi == -61, "RSSI decoded");
    check(device.setup_data.size() == 13 && device.setup_data[0] == 6, "nested variant bytes decoded");
    auto other = properties_signal("/org/bluez/hci1/dev_01_02_03_04_05_06");
    aw::process_signal(other.get(), adapter, devices);
    check(devices.size() == 1, "other adapter ignored");
    aw::DeviceMap added;
    auto appeared = interfaces_signal(path);
    aw::process_signal(appeared.get(), adapter, added);
    check(added.size() == 1 && added.at(path).has_setup_beacon, "InterfacesAdded decoded");
    auto objects = managed_objects();
    check(aw::find_adapter(objects.get()) == std::optional<std::string>{adapter}, "adapter selection ordered");
    try {
        (void)aw::scan_for_devices(std::chrono::milliseconds(0));
        check(false, "invalid timeout is rejected before D-Bus connection");
    } catch (const std::runtime_error&) {
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
