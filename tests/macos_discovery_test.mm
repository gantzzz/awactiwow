#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>

// Exercise the discovery delegate with fake callback data; do not construct a
// CBCentralManager or invoke a Bluetooth scan in this offline test.
#include "../src/platform/discovery_macos.mm"

#include <cstdlib>
#include <iostream>

@interface AWTestPeripheral : NSObject
@property(nonatomic, strong) NSUUID* identifier;
@property(nonatomic, copy) NSString* name;
@end
@implementation AWTestPeripheral
@end

namespace {
int failures = 0;
void check(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
}  // namespace

int main() {
    @autoreleasepool {
        AWDiscoveryDelegate* delegate = [[AWDiscoveryDelegate alloc] init];
        NSObject* fakeCentral = [[NSObject alloc] init];
        AWTestPeripheral* peripheral = [[AWTestPeripheral alloc] init];
        peripheral.identifier = [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000001"];
        peripheral.name = @"synthetic";
        const std::uint8_t data[] = {6, 0x20, 0x80, 0, 0, 0, 0x64, 0x39, 0x20, 0, 0xd0, 0x10, 0};
        NSDictionary* advertisement = @{
            CBAdvertisementDataServiceDataKey: @{
                [CBUUID UUIDWithString:@"FE25"]: [NSData dataWithBytes:data length:sizeof(data)]
            }
        };
        [delegate centralManager:(CBCentralManager*)fakeCentral didDiscoverPeripheral:(CBPeripheral*)peripheral
               advertisementData:advertisement RSSI:@(-61)];
        NSDictionary* record = delegate.records[peripheral.identifier];
        check(delegate.records.count == 1, "service data creates one candidate");
        check([record[@"serviceData"] length] == sizeof(data), "service data retained");
        check([record[@"rssi"] intValue] == -61, "RSSI retained");
        check([record[@"name"] isEqualToString:@"synthetic"], "device name retained");
        NSDictionary* irrelevant = @{
            CBAdvertisementDataServiceUUIDsKey: @[[CBUUID UUIDWithString:@"180F"]]
        };
        AWTestPeripheral* other = [[AWTestPeripheral alloc] init];
        other.identifier = [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000002"];
        [delegate centralManager:(CBCentralManager*)fakeCentral didDiscoverPeripheral:(CBPeripheral*)other
               advertisementData:irrelevant RSSI:@(-60)];
        check(delegate.records.count == 1, "non-FE25 ignored");
        NSDictionary* uuidOnly = @{
            CBAdvertisementDataServiceUUIDsKey: @[[CBUUID UUIDWithString:@"0000FE25-0000-1000-8000-00805F9B34FB"]]
        };
        [delegate centralManager:(CBCentralManager*)fakeCentral didDiscoverPeripheral:(CBPeripheral*)other
               advertisementData:uuidOnly RSSI:@127];
        NSDictionary* second = delegate.records[other.identifier];
        check(delegate.records.count == 2, "FE25 service UUID candidate");
        check(second[@"rssi"] == nil, "RSSI 127 treated as unavailable");
        delegate.closed = YES;
        AWTestPeripheral* afterClose = [[AWTestPeripheral alloc] init];
        afterClose.identifier = [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000003"];
        [delegate centralManager:(CBCentralManager*)fakeCentral didDiscoverPeripheral:(CBPeripheral*)afterClose
               advertisementData:advertisement RSSI:@(-61)];
        check(delegate.records.count == 2, "callbacks after close ignored");
        try {
            (void)aw::scan_for_devices(std::chrono::milliseconds(0));
            check(false, "invalid timeout is rejected before CoreBluetooth creation");
        } catch (const std::runtime_error&) {
        }
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
