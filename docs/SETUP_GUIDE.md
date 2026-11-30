# Setup Guide

## Scope and prerequisites

Live operation is experimental and has been exercised on a Raspberry Pi Zero 2 W with its onboard Bluetooth controller and a single Watch7,18 / watchOS 26.2 build. Pairing/re-pairing can change device state. Do not use a Watch you rely on for the experiment.

Use Linux with a C++20 compiler, CMake 3.20+, OpenSSL 3.5+, Zlib, BlueZ tools, D-Bus, and `pkg-config`. Debian-family systems need the equivalent of `build-essential cmake ninja-build libssl-dev zlib1g-dev libdbus-1-dev libbluetooth-dev dbus`. Build and test:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

## Bluetooth ownership

The pairing flow uses Linux `HCI_CHANNEL_USER`, not a BlueZ D-Bus GATT connection. The launcher restarts `bluetooth.service` to recover the controller, then `awactiwow control` takes the selected adapter's user channel. Do not run another controller owner simultaneously. The process requires elevated Bluetooth privileges; follow the host's least-privilege policy rather than making device files world-writable.

## Pair and activate

To cross-build and deploy to a Raspberry Pi using the helper script:

```sh
./tools/remote_deploy.sh build
AW_TARGET_HOST=user@host ./tools/remote_deploy.sh deploy
AW_TARGET_HOST=user@host ./tools/remote_deploy.sh run selftest
```

`remote_deploy.sh build` invokes `docker/Dockerfile.rpi-arm64` (`--target export`) to place `awactiwow`, `libcrypto.so.3`, and `libssl.so.3` into `AW_OUT_DIR` (default `dist-rpi-arm64`). `remote_deploy.sh deploy` creates the remote directory (`AW_REMOTE_DIR`, default `awactiwow`) with mode `700` and copies `awactiwow`, sibling `libcrypto.so.3`/`libssl.so.3` if present, `aw_activate.sh`, `awctl.py`, and `bulletin_send.py`.

Or, if copying manually onto the Pi, place `awactiwow`, `aw_activate.sh`, `awctl.py`, and `bulletin_send.py` into a private directory (`$DIR`). Confirm `ADAPTER` (default `0`) and pass `--rpi-gpio-reset` (or set `RPI_GPIO_RESET=1`) only on a compatible Pi when an explicit GPIO 42 reset is needed.

```sh
./aw_activate.sh selftest
./aw_activate.sh pair
```

When prompted, enter the six-digit code shown on the Watch. The CLI stores `.awactiwow-bond` and identity files in its working directory (`$DIR` when invoked via `aw_activate.sh`); protect and back them up securely. Never share those files.

## Reconnect and App Store sync

```sh
./aw_activate.sh resume
AW_APPSTORE_ACCOUNT_FILE=/private/path/account.properties ./aw_activate.sh appstore
AW_APPSTORE_ACCOUNT_FILE=/private/path/account.properties ./aw_activate.sh appstore-add
```

An account file is optional; the launcher can prompt interactively. Account values are sensitive and must not be placed on a command line or in logs. After records are synchronized, open the App Store on the Watch, choose Get for an app, and complete password/sign-in prompts on the Watch.

## Persistent notifications

```sh
./aw_activate.sh session-start
./aw_activate.sh wait-ready
./aw_activate.sh probe --title "Test" --body "Hello from awactiwow"
./aw_activate.sh session-stop
```

Runtime sockets, logs, FIFOs, and pid files belong in a user-private runtime directory. Retain only sanitized diagnostics. `tools/bulletin_send.py selftest` uses a mock UNIX socket and does not contact a Watch.

## macOS

macOS supports passive CoreBluetooth discovery only. Raw-HCI pairing and session operation are not supported by this path.
