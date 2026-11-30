#include "aw/advertisement.hpp"
#include "aw/discovery.hpp"

#include <dbus/dbus.h>

#include <chrono>
#include <cstdlib>
#include <future>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {

struct Error {
    DBusError value;
    Error() { dbus_error_init(&value); }
    ~Error() { dbus_error_free(&value); }
};
struct MessageDeleter {
    void operator()(DBusMessage* message) const { if (message != nullptr) dbus_message_unref(message); }
};
using Message = std::unique_ptr<DBusMessage, MessageDeleter>;

void require(bool condition, const char* error) {
    if (!condition) throw std::runtime_error(error);
}
void open(DBusMessageIter& parent, int type, const char* signature, DBusMessageIter& child) {
    require(dbus_message_iter_open_container(&parent, type, signature, &child), "open container");
}
void close(DBusMessageIter& parent, DBusMessageIter& child) {
    require(dbus_message_iter_close_container(&parent, &child), "close container");
}
void basic(DBusMessageIter& iter, int type, const void* value) {
    require(dbus_message_iter_append_basic(&iter, type, value), "append value");
}

void append_properties(DBusMessageIter& parent) {
    DBusMessageIter properties, property, variant, dictionary, service, byte_variant, bytes;
    open(parent, DBUS_TYPE_ARRAY, "{sv}", properties);
    open(properties, DBUS_TYPE_DICT_ENTRY, nullptr, property);
    const char* key = "ServiceData";
    basic(property, DBUS_TYPE_STRING, &key);
    open(property, DBUS_TYPE_VARIANT, "a{sv}", variant);
    open(variant, DBUS_TYPE_ARRAY, "{sv}", dictionary);
    open(dictionary, DBUS_TYPE_DICT_ENTRY, nullptr, service);
    const char* uuid = "0000fe25-0000-1000-8000-00805f9b34fb";
    basic(service, DBUS_TYPE_STRING, &uuid);
    open(service, DBUS_TYPE_VARIANT, "ay", byte_variant);
    open(byte_variant, DBUS_TYPE_ARRAY, "y", bytes);
    const unsigned char sample[] = {6, 0x20, 0x80, 0, 0, 0, 0x64, 0x39, 0x20, 0, 0xd0, 0x10, 0};
    for (const auto& byte : sample) basic(bytes, DBUS_TYPE_BYTE, &byte);
    close(byte_variant, bytes);
    close(service, byte_variant);
    close(dictionary, service);
    close(variant, dictionary);
    close(property, variant);
    close(properties, property);
    close(parent, properties);
}

void send(DBusConnection* connection, Message& message) {
    require(message != nullptr, "message allocation");
    require(dbus_connection_send(connection, message.get(), nullptr), "send mock reply");
    dbus_connection_flush(connection);
}

Message adapter_reply(DBusMessage* call) {
    Message reply{dbus_message_new_method_return(call)};
    require(reply != nullptr, "allocate adapter reply");
    DBusMessageIter root, objects, object, interfaces, iface, properties;
    dbus_message_iter_init_append(reply.get(), &root);
    open(root, DBUS_TYPE_ARRAY, "{oa{sa{sv}}}", objects);
    open(objects, DBUS_TYPE_DICT_ENTRY, nullptr, object);
    const char* path = "/org/bluez/hci0";
    basic(object, DBUS_TYPE_OBJECT_PATH, &path);
    open(object, DBUS_TYPE_ARRAY, "{sa{sv}}", interfaces);
    open(interfaces, DBUS_TYPE_DICT_ENTRY, nullptr, iface);
    const char* name = "org.bluez.Adapter1";
    basic(iface, DBUS_TYPE_STRING, &name);
    open(iface, DBUS_TYPE_ARRAY, "{sv}", properties);
    close(iface, properties);
    close(interfaces, iface);
    close(object, interfaces);
    close(objects, object);
    close(root, objects);
    return reply;
}

Message discovery_signal() {
    Message signal{dbus_message_new_signal("/org/bluez/hci0/dev_01_02_03_04_05_06",
                                         "org.freedesktop.DBus.Properties", "PropertiesChanged")};
    require(signal != nullptr, "allocate device signal");
    DBusMessageIter root, invalidated;
    dbus_message_iter_init_append(signal.get(), &root);
    const char* name = "org.bluez.Device1";
    basic(root, DBUS_TYPE_STRING, &name);
    append_properties(root);
    open(root, DBUS_TYPE_ARRAY, "s", invalidated);
    close(root, invalidated);
    return signal;
}

struct ServerResult { bool started; bool stopped; };

ServerResult fake_bluez(std::promise<void>& ready) {
    bool signaled = false;
    DBusConnection* connection = nullptr;
    try {
        Error error;
        connection = dbus_bus_get_private(DBUS_BUS_SYSTEM, &error.value);
        require(connection != nullptr, "connect to private test bus");
        dbus_connection_set_exit_on_disconnect(connection, FALSE);
        const int result = dbus_bus_request_name(connection, "org.bluez", DBUS_NAME_FLAG_DO_NOT_QUEUE, &error.value);
        require(result == DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER, "own fake org.bluez name");
        ready.set_value();
        signaled = true;
        bool started = false;
        bool stopped = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (std::chrono::steady_clock::now() < deadline && !stopped) {
            require(dbus_connection_read_write(connection, 100), "read test bus");
            while (Message message{dbus_connection_pop_message(connection)}) {
                if (dbus_message_is_method_call(message.get(), "org.freedesktop.DBus.ObjectManager", "GetManagedObjects")) {
                    auto reply = adapter_reply(message.get());
                    send(connection, reply);
                } else if (dbus_message_is_method_call(message.get(), "org.bluez.Adapter1", "StartDiscovery")) {
                    started = true;
                    Message reply{dbus_message_new_method_return(message.get())};
                    send(connection, reply);
                    auto signal = discovery_signal();
                    send(connection, signal);
                } else if (dbus_message_is_method_call(message.get(), "org.bluez.Adapter1", "StopDiscovery")) {
                    stopped = true;
                    Message reply{dbus_message_new_method_return(message.get())};
                    send(connection, reply);
                }
            }
        }
        dbus_connection_close(connection);
        dbus_connection_unref(connection);
        return {started, stopped};
    } catch (...) {
        if (!signaled) ready.set_exception(std::current_exception());
        if (connection != nullptr) {
            dbus_connection_close(connection);
            dbus_connection_unref(connection);
        }
        throw;
    }
}

}  // namespace

int main() {
    try {
        require(dbus_threads_init_default(), "initialize D-Bus threading");
        const char* address = std::getenv("DBUS_SESSION_BUS_ADDRESS");
        require(address != nullptr, "requires dbus-run-session");
        require(setenv("DBUS_SYSTEM_BUS_ADDRESS", address, 1) == 0, "redirect system bus to private session bus");
        std::promise<void> ready;
        auto ready_future = ready.get_future();
        auto server = std::async(std::launch::async, fake_bluez, std::ref(ready));
        ready_future.get();
        const auto devices = aw::scan_for_devices(std::chrono::milliseconds(150));
        const auto outcome = server.get();
        require(outcome.started && outcome.stopped, "discovery lease must be started and stopped");
        require(devices.size() == 1, "fake discovery must return one candidate");
        const auto metadata = aw::parse_setup_advertisement(devices.front().setup_data);
        require(metadata && metadata->product_type() == "Watch7,18", "fake FE25 beacon must decode");
        std::cout << "Private-bus BlueZ integration passed\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
