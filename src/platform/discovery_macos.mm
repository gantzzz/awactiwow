#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>

#include "aw/discovery.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

bool is_fe25(CBUUID* uuid) {
    if (uuid == nil) {
        return false;
    }
    NSString* text = uuid.UUIDString;
    return [text caseInsensitiveCompare:@"FE25"] == NSOrderedSame ||
           [text caseInsensitiveCompare:@"0000FE25-0000-1000-8000-00805F9B34FB"] == NSOrderedSame;
}

std::string utf8(NSString* text) {
    if (text == nil) {
        return {};
    }
    const char* bytes = text.UTF8String;
    return bytes == nullptr ? std::string{} : std::string{bytes};
}

}  // namespace

@interface AWDiscoveryDelegate : NSObject <CBCentralManagerDelegate>
@property(nonatomic, strong) CBCentralManager* central;
@property(nonatomic, strong) NSMutableDictionary<NSUUID*, NSMutableDictionary*>* records;
@property(nonatomic, copy) NSString* failure;
@property(nonatomic, assign) BOOL ready;
@property(nonatomic, assign) BOOL scanning;
@property(nonatomic, assign) BOOL closed;
@end

@implementation AWDiscoveryDelegate

- (instancetype)init {
    self = [super init];
    if (self != nil) {
        _records = [[NSMutableDictionary alloc] init];
    }
    return self;
}

- (void)centralManagerDidUpdateState:(CBCentralManager*)central {
    if (self.closed) {
        return;
    }
    switch (central.state) {
        case CBManagerStatePoweredOn:
            self.ready = YES;
            if (!self.scanning) {
                // Unfiltered scanning also sees FE25 service-data advertisements
                // which do not include FE25 in the advertised service UUID list.
                [central scanForPeripheralsWithServices:nil
                    options:@{CBCentralManagerScanOptionAllowDuplicatesKey: @YES}];
                self.scanning = YES;
            }
            break;
        case CBManagerStatePoweredOff:
            self.failure = @"Bluetooth is powered off";
            break;
        case CBManagerStateUnauthorized:
            self.failure = @"Bluetooth discovery is not authorized";
            break;
        case CBManagerStateUnsupported:
            self.failure = @"Bluetooth LE is not supported by this host";
            break;
        case CBManagerStateResetting:
        case CBManagerStateUnknown:
        default:
            break;
    }
}

- (void)centralManager:(CBCentralManager*)central
 didDiscoverPeripheral:(CBPeripheral*)peripheral
     advertisementData:(NSDictionary<NSString*, id>*)advertisement
                  RSSI:(NSNumber*)rssi {
    (void)central;
    if (self.closed || peripheral.identifier == nil) {
        return;
    }
    NSData* serviceData = nil;
    NSDictionary* services = advertisement[CBAdvertisementDataServiceDataKey];
    if ([services isKindOfClass:[NSDictionary class]]) {
        for (id key in services) {
            id value = services[key];
            if ([key isKindOfClass:[CBUUID class]] && is_fe25((CBUUID*)key) &&
                [value isKindOfClass:[NSData class]]) {
                serviceData = (NSData*)value;
                break;
            }
        }
    }
    bool hasService = serviceData != nil;
    id advertisedUUIDs = advertisement[CBAdvertisementDataServiceUUIDsKey];
    if ([advertisedUUIDs isKindOfClass:[NSArray class]]) {
        for (id value in (NSArray*)advertisedUUIDs) {
            if ([value isKindOfClass:[CBUUID class]] && is_fe25((CBUUID*)value)) {
                hasService = true;
            }
        }
    }
    if (!hasService) {
        return;
    }

    NSMutableDictionary* record = self.records[peripheral.identifier];
    if (record == nil) {
        // Bound memory if a noisy environment continually rotates addresses.
        if (self.records.count >= 256) {
            return;
        }
        record = [[NSMutableDictionary alloc] init];
        self.records[peripheral.identifier] = record;
    }
    record[@"id"] = peripheral.identifier.UUIDString;
    NSString* name = peripheral.name;
    if (name == nil && [advertisement[CBAdvertisementDataLocalNameKey] isKindOfClass:[NSString class]]) {
        name = advertisement[CBAdvertisementDataLocalNameKey];
    }
    if (name != nil) {
        record[@"name"] = name;
    }
    if (rssi != nil && rssi.integerValue != 127) {
        record[@"rssi"] = rssi;
    }
    if (serviceData != nil && serviceData.length <= 255) {
        record[@"serviceData"] = serviceData;
    }
}

@end

namespace aw {

std::vector<DiscoveredDevice> scan_for_devices(std::chrono::milliseconds timeout) {
    if (timeout.count() < 1 || timeout.count() > 60000) {
        throw std::runtime_error("scan timeout must be between 1 and 60000 ms");
    }
    @autoreleasepool {
        // All callbacks and materialization are confined to one dispatch queue.
        dispatch_queue_t queue = dispatch_queue_create("org.awactiwow.discovery", DISPATCH_QUEUE_SERIAL);
        AWDiscoveryDelegate* delegate = [[AWDiscoveryDelegate alloc] init];
        CBCentralManager* central = [[CBCentralManager alloc] initWithDelegate:delegate queue:queue options:nil];
        dispatch_sync(queue, ^{ delegate.central = central; });

        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            __block bool failed = false;
            dispatch_sync(queue, ^{ failed = delegate.failure != nil; });
            if (failed) {
                break;
            }
            const auto remaining = deadline - std::chrono::steady_clock::now();
            if (remaining <= std::chrono::steady_clock::duration::zero()) {
                break;
            }
            const auto maximum_wait = std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                std::chrono::milliseconds(50));
            const auto wait = remaining < maximum_wait ? remaining : maximum_wait;
            NSDate* until = [NSDate dateWithTimeIntervalSinceNow:std::chrono::duration<double>(wait).count()];
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:until];
        }

        __block NSString* failure = nil;
        __block BOOL wasReady = NO;
        auto devices = std::make_shared<std::vector<DiscoveredDevice>>();
        dispatch_sync(queue, ^{
            delegate.closed = YES;
            if (delegate.scanning) {
                [central stopScan];
                delegate.scanning = NO;
            }
            wasReady = delegate.ready;
            failure = delegate.failure;
            for (NSUUID* key in delegate.records) {
                NSDictionary* record = delegate.records[key];
                DiscoveredDevice device;
                device.id = utf8(record[@"id"]);
                device.name = utf8(record[@"name"]);
                NSNumber* strength = record[@"rssi"];
                device.has_rssi = strength != nil;
                if (strength != nil) {
                    device.rssi = strength.intValue;
                }
                device.has_setup_beacon = true;
                NSData* data = record[@"serviceData"];
                if (data != nil && data.length != 0) {
                    const auto* bytes = static_cast<const std::uint8_t*>(data.bytes);
                    device.setup_data.assign(bytes, bytes + data.length);
                }
                devices->push_back(std::move(device));
            }
            delegate.central = nil;
        });
        if (failure != nil) {
            throw std::runtime_error(utf8(failure));
        }
        if (!wasReady) {
            throw std::runtime_error("Bluetooth adapter did not become ready before the scan deadline");
        }
        return std::move(*devices);
    }
}

}  // namespace aw
