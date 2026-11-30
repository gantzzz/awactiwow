# awactiwow

An experimental Apple Watch connectivity toolkit for protocol research. It implements a Linux Bluetooth pairing and session path plus account synchronization and native notification delivery. Hardware validation is real but narrow - one Raspberry Pi Zero 2 W and one Apple Watch Series 11 GPS (`Watch7,18`) running watchOS 26.2 (`23S303`). See [Provenance](docs/PROVENANCE.md).

## Verified capabilities

| Capability | Evidence / scope |
|---|---|
| BLE pairing and activation | Observed on Pi Zero 2 W with `Watch7,18`, watchOS 26.2 |
| Persistent reconnect | Observed on the same hardware |
| App Store account sync and sign-in | Observed on the same hardware; Watch-side Get/password steps are interactive |
| Native notifications | `BulletinDistributor` banner, haptics, sound and UTF-8 text observed on the same hardware |
| macOS | Passive CoreBluetooth discovery only; no raw HCI pairing path |

## Limitations and safety

- Only one Watch model and software build have been tested. This is not a supported consumer product.
- Bluetooth Internet Relay is blocked by watchOS on GPS-only watches; the Watch uses Wi-Fi directly.
- Custom notification section icons (`BLTPBSectionIcon`) are not implemented; notifications use the default `!` icon.
- **This project does not bypass Activation Lock.** It does not recover credentials or grant account access. Use only devices you own or are authorized to configure.
- Operations other than offline decoding/tests can affect Bluetooth state and disclose device identifiers. Review commands and protect logs/bond data.

## Architecture

```text
Apple Watch
    | BLE HCI / L2CAP / SMP / ERTM
    v
awactiwow (Linux HCI_CHANNEL_USER; pairing, activation, reconnect, IDS)
    | private ControlLink UNIX socket
    +---- awctl.py (session control)
    +---- bulletin_send.py (BulletinDistributor RPC)
```

See [Architecture](docs/ARCHITECTURE.md), [Protocols](docs/PROTOCOLS.md), [Setup](docs/SETUP_GUIDE.md), [Troubleshooting](docs/TROUBLESHOOTING.md), and [Provenance](docs/PROVENANCE.md).

## Requirements and build

CMake 3.20+, C++20 compiler, OpenSSL 3.5+, Zlib and Threads. Linux additionally needs BlueZ, D-Bus development files, `pkg-config`, and `dbus-run-session` for all tests. macOS provides passive CoreBluetooth discovery, not the Linux raw-HCI session path.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
./build/awactiwow status
```

Containers use Debian Trixie with OpenSSL 3.5+: `docker build -f docker/Dockerfile.linux .` or `docker buildx build --platform linux/arm64 -f docker/Dockerfile.rpi-arm64 .`.

## Quickstart - Linux / Raspberry Pi

Pairing and recovery commands can change controller state. Read the setup guide first and do not run them against a working device casually. Install/build prerequisites from [Setup Guide](docs/SETUP_GUIDE.md), then from the installation directory:

```sh
./aw_activate.sh pair
./aw_activate.sh resume
AW_APPSTORE_ACCOUNT_FILE=/path/to/private-account-file ./aw_activate.sh appstore-add
./aw_activate.sh session-start
./aw_activate.sh probe --title "Test" --body "Hello from awactiwow"
./aw_activate.sh session-stop
```

For the account file, use a private file containing the expected account metadata format; alternatively, enter the identifier interactively when prompted. Sign-in/password confirmation occurs on the Watch. Never commit account files, bond keys, logs, or HCI captures.

Offline advertisement decoding example:

```sh
./build/awactiwow decode-fe25 06208000000064392000d01000
```

## Security, provenance, and licensing

- **License:** Source-available — **All Rights Reserved (Personal Non-Commercial Use Only)**. See [LICENSE](LICENSE). Personal, private, non-commercial use on hardware you own is permitted; any commercial use, redistribution, or derivative distribution requires prior written permission.
- **Commercial licensing & acquisition inquiries:** `moskvicheff@gmail.com`
- **Provenance:** Clean-room C++20 implementation — see [Provenance](docs/PROVENANCE.md).
- **Security:** See [Security](SECURITY.md) for vulnerability reporting and sensitive-data handling.
- **Contributions:** External code contributions are not accepted (see [Contributing](CONTRIBUTING.md)).
