#include "aw/discovery.hpp"

#include <dbus/dbus.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr char kBluez[] = "org.bluez";
constexpr char kAdapter[] = "org.bluez.Adapter1";
constexpr char kDevice[] = "org.bluez.Device1";
constexpr char kObjectManager[] = "org.freedesktop.DBus.ObjectManager";
constexpr char kProperties[] = "org.freedesktop.DBus.Properties";
constexpr int kCallTimeoutMs = 3000;
constexpr std::size_t kMaxDevices = 256;

struct Error {
    DBusError value;
    Error() { dbus_error_init(&value); }
    ~Error() { dbus_error_free(&value); }
    Error(const Error&) = delete;
    Error& operator=(const Error&) = delete;
    [[nodiscard]] std::string message() const {
        return dbus_error_is_set(&value) && value.message != nullptr ? value.message : "unknown D-Bus error";
    }
};
struct MessageDeleter {
    void operator()(DBusMessage* message) const { if (message != nullptr) dbus_message_unref(message); }
};
using Message = std::unique_ptr<DBusMessage, MessageDeleter>;

class Connection {
public:
    Connection() {
        Error error;
        connection_ = dbus_bus_get_private(DBUS_BUS_SYSTEM, &error.value);
        if (connection_ == nullptr) {
            throw std::runtime_error("Cannot connect to system D-Bus: " + error.message());
        }
        dbus_connection_set_exit_on_disconnect(connection_, FALSE);
    }
    ~Connection() {
        dbus_connection_close(connection_);
        dbus_connection_unref(connection_);
    }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    [[nodiscard]] DBusConnection* get() const { return connection_; }
private:
    DBusConnection* connection_ = nullptr;
};

Message call(DBusConnection* connection, const char* path, const char* interface, const char* method) {
    Message request{dbus_message_new_method_call(kBluez, path, interface, method)};
    if (!request) {
        throw std::runtime_error("Unable to allocate D-Bus request");
    }
    Error error;
    Message reply{dbus_connection_send_with_reply_and_block(connection, request.get(), kCallTimeoutMs, &error.value)};
    if (!reply) {
        throw std::runtime_error(std::string("BlueZ ") + method + " failed: " + error.message());
    }
    return reply;
}

class DiscoveryLease {
public:
    DiscoveryLease(DBusConnection* connection, std::string path) : connection_(connection), path_(std::move(path)) {
        (void)call(connection_, path_.c_str(), kAdapter, "StartDiscovery");
        active_ = true;
    }
    ~DiscoveryLease() {
        if (active_) {
            try {
                (void)call(connection_, path_.c_str(), kAdapter, "StopDiscovery");
            } catch (...) {
                // Closing this private D-Bus connection releases its discovery lease.
            }
        }
    }
    DiscoveryLease(const DiscoveryLease&) = delete;
    DiscoveryLease& operator=(const DiscoveryLease&) = delete;
private:
    DBusConnection* connection_;
    std::string path_;
    bool active_ = false;
};

std::string string_value(DBusMessageIter& iter, int type) {
    if (dbus_message_iter_get_arg_type(&iter) != type) {
        return {};
    }
    const char* value = nullptr;
    dbus_message_iter_get_basic(&iter, &value);
    return value != nullptr ? value : "";
}

bool is_fe25(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
    });
    return value == "FE25" || value == "0000FE25-0000-1000-8000-00805F9B34FB";
}

bool is_device_of(std::string_view path, std::string_view adapter) {
    return path.size() > adapter.size() + 1 && path.starts_with(adapter) &&
           path[adapter.size()] == '/' && path.substr(adapter.size() + 1).starts_with("dev_");
}

using DeviceMap = std::map<std::string, DiscoveredDevice>;
DiscoveredDevice* find_or_add(DeviceMap& devices, const std::string& path) {
    const auto existing = devices.find(path);
    if (existing != devices.end()) {
        return &existing->second;
    }
    if (devices.size() >= kMaxDevices) {
        return nullptr;
    }
    auto [it, inserted] = devices.try_emplace(path);
    (void)inserted;
    it->second.id = path;
    return &it->second;
}

void parse_service_data(DBusMessageIter& array, DiscoveredDevice& device) {
    if (dbus_message_iter_get_arg_type(&array) != DBUS_TYPE_ARRAY) {
        return;
    }
    DBusMessageIter entry;
    dbus_message_iter_recurse(&array, &entry);
    while (dbus_message_iter_get_arg_type(&entry) == DBUS_TYPE_DICT_ENTRY) {
        DBusMessageIter item;
        dbus_message_iter_recurse(&entry, &item);
        const auto uuid = string_value(item, DBUS_TYPE_STRING);
        if (is_fe25(uuid) && dbus_message_iter_next(&item) &&
            dbus_message_iter_get_arg_type(&item) == DBUS_TYPE_VARIANT) {
            DBusMessageIter variant;
            dbus_message_iter_recurse(&item, &variant);
            if (dbus_message_iter_get_arg_type(&variant) == DBUS_TYPE_ARRAY &&
                dbus_message_iter_get_element_type(&variant) == DBUS_TYPE_BYTE) {
                DBusMessageIter bytes;
                dbus_message_iter_recurse(&variant, &bytes);
                std::vector<std::uint8_t> data;
                while (dbus_message_iter_get_arg_type(&bytes) == DBUS_TYPE_BYTE && data.size() <= 255U) {
                    unsigned char value = 0;
                    dbus_message_iter_get_basic(&bytes, &value);
                    data.push_back(value);
                    dbus_message_iter_next(&bytes);
                }
                if (data.size() <= 255U && dbus_message_iter_get_arg_type(&bytes) == DBUS_TYPE_INVALID) {
                    device.setup_data = std::move(data);
                    device.has_setup_beacon = true;
                }
            }
        }
        dbus_message_iter_next(&entry);
    }
}

void parse_properties(DBusMessageIter& properties, DiscoveredDevice& device) {
    if (dbus_message_iter_get_arg_type(&properties) != DBUS_TYPE_ARRAY) {
        return;
    }
    DBusMessageIter entry;
    dbus_message_iter_recurse(&properties, &entry);
    while (dbus_message_iter_get_arg_type(&entry) == DBUS_TYPE_DICT_ENTRY) {
        DBusMessageIter item;
        dbus_message_iter_recurse(&entry, &item);
        const auto name = string_value(item, DBUS_TYPE_STRING);
        if (!dbus_message_iter_next(&item) || dbus_message_iter_get_arg_type(&item) != DBUS_TYPE_VARIANT) {
            dbus_message_iter_next(&entry);
            continue;
        }
        DBusMessageIter value;
        dbus_message_iter_recurse(&item, &value);
        if (name == "Name" || name == "Alias") {
            const auto text = string_value(value, DBUS_TYPE_STRING);
            if (!text.empty()) {
                device.name = text.substr(0, 128);
            }
        } else if (name == "RSSI" && dbus_message_iter_get_arg_type(&value) == DBUS_TYPE_INT16) {
            dbus_int16_t strength = 0;
            dbus_message_iter_get_basic(&value, &strength);
            device.rssi = strength;
            device.has_rssi = true;
        } else if (name == "ServiceData") {
            parse_service_data(value, device);
        } else if (name == "UUIDs" && dbus_message_iter_get_arg_type(&value) == DBUS_TYPE_ARRAY) {
            DBusMessageIter uuid;
            dbus_message_iter_recurse(&value, &uuid);
            while (dbus_message_iter_get_arg_type(&uuid) == DBUS_TYPE_STRING) {
                if (is_fe25(string_value(uuid, DBUS_TYPE_STRING))) {
                    device.has_setup_beacon = true;
                }
                dbus_message_iter_next(&uuid);
            }
        }
        dbus_message_iter_next(&entry);
    }
}

void parse_interfaces(DBusMessageIter& interfaces, const std::string& path,
                      const std::string& adapter, DeviceMap& devices) {
    if (!is_device_of(path, adapter) || dbus_message_iter_get_arg_type(&interfaces) != DBUS_TYPE_ARRAY) {
        return;
    }
    DBusMessageIter entry;
    dbus_message_iter_recurse(&interfaces, &entry);
    while (dbus_message_iter_get_arg_type(&entry) == DBUS_TYPE_DICT_ENTRY) {
        DBusMessageIter item;
        dbus_message_iter_recurse(&entry, &item);
        const auto interface = string_value(item, DBUS_TYPE_STRING);
        if (interface == kDevice && dbus_message_iter_next(&item)) {
            if (auto* device = find_or_add(devices, path)) {
                parse_properties(item, *device);
            }
        }
        dbus_message_iter_next(&entry);
    }
}

std::optional<std::string> find_adapter(DBusMessage* reply) {
    DBusMessageIter root;
    if (!dbus_message_iter_init(reply, &root) || dbus_message_iter_get_arg_type(&root) != DBUS_TYPE_ARRAY) {
        throw std::runtime_error("BlueZ returned malformed GetManagedObjects response");
    }
    std::optional<std::string> selected;
    DBusMessageIter object;
    dbus_message_iter_recurse(&root, &object);
    while (dbus_message_iter_get_arg_type(&object) == DBUS_TYPE_DICT_ENTRY) {
        DBusMessageIter item;
        dbus_message_iter_recurse(&object, &item);
        const auto path = string_value(item, DBUS_TYPE_OBJECT_PATH);
        if (dbus_message_iter_next(&item) && dbus_message_iter_get_arg_type(&item) == DBUS_TYPE_ARRAY) {
            DBusMessageIter iface;
            dbus_message_iter_recurse(&item, &iface);
            while (dbus_message_iter_get_arg_type(&iface) == DBUS_TYPE_DICT_ENTRY) {
                DBusMessageIter entry;
                dbus_message_iter_recurse(&iface, &entry);
                if (string_value(entry, DBUS_TYPE_STRING) == kAdapter && !path.empty() &&
                    (!selected || path < *selected)) {
                    selected = path;
                }
                dbus_message_iter_next(&iface);
            }
        }
        dbus_message_iter_next(&object);
    }
    return selected;
}

// Preserve object paths from the D-Bus signal itself, not from its argument list.
void process_signal(DBusMessage* message, const std::string& adapter, DeviceMap& devices) {
    DBusMessageIter root;
    if (!dbus_message_iter_init(message, &root)) {
        return;
    }
    if (dbus_message_is_signal(message, kObjectManager, "InterfacesAdded")) {
        const auto path = string_value(root, DBUS_TYPE_OBJECT_PATH);
        if (dbus_message_iter_next(&root)) {
            parse_interfaces(root, path, adapter, devices);
        }
    } else if (dbus_message_is_signal(message, kProperties, "PropertiesChanged")) {
        const char* raw_path = dbus_message_get_path(message);
        const std::string path = raw_path != nullptr ? raw_path : "";
        if (is_device_of(path, adapter) && string_value(root, DBUS_TYPE_STRING) == kDevice &&
            dbus_message_iter_next(&root)) {
            if (auto* device = find_or_add(devices, path)) {
                parse_properties(root, *device);
            }
        }
    }
}

void add_match(DBusConnection* connection, const char* rule) {
    Error error;
    dbus_bus_add_match(connection, rule, &error.value);
    if (dbus_error_is_set(&error.value)) {
        throw std::runtime_error("Cannot subscribe to BlueZ signals: " + error.message());
    }
}

}  // namespace

std::vector<DiscoveredDevice> scan_for_devices(std::chrono::milliseconds timeout) {
    if (timeout.count() < 1 || timeout.count() > 60000) {
        throw std::runtime_error("scan timeout must be between 1 and 60000 ms");
    }
    Connection connection;
    auto objects = call(connection.get(), "/", kObjectManager, "GetManagedObjects");
    const auto adapter = find_adapter(objects.get());
    if (!adapter) {
        throw std::runtime_error("No BlueZ Bluetooth adapter is exposed on the system bus");
    }
    add_match(connection.get(), "type='signal',sender='org.bluez',interface='org.freedesktop.DBus.ObjectManager',member='InterfacesAdded'");
    add_match(connection.get(), "type='signal',sender='org.bluez',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'");
    DiscoveryLease lease(connection.get(), *adapter);
    DeviceMap devices;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        const auto wait = static_cast<int>(std::clamp<std::int64_t>(remaining.count(), 1, 100));
        if (!dbus_connection_read_write(connection.get(), wait)) {
            throw std::runtime_error("System D-Bus disconnected during discovery");
        }
        while (Message message{dbus_connection_pop_message(connection.get())}) {
            process_signal(message.get(), *adapter, devices);
        }
    }
    std::vector<DiscoveredDevice> result;
    for (auto& [path, device] : devices) {
        (void)path;
        if (device.has_setup_beacon) {
            result.push_back(std::move(device));
        }
    }
    return result;
}

}  // namespace aw
