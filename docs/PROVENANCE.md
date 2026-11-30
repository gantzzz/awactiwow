# Clean-Room Provenance Record

This document is a technical clean-room provenance record, not formal legal counsel. Licensing terms are governed solely by [LICENSE](../LICENSE).

## Two-Team Clean-Room Reimplementation

All protocol, cryptographic, transport, and Linux session `.cpp` modules were reimplemented through a two-team clean-room process:

- **Team 1 (Specification Writers):** Authored 13 code-free wire-protocol and state-machine specifications documenting only interoperability requirements, protocol constants, framing layouts, and state transitions.
- **Physical Isolation:** All 75 prior protocol and Linux session `.cpp` files (`src/*.cpp`, `src/cli/linux_hci_helpers.cpp`, `src/cli/session_probe.cpp`) were deleted prior to Team 2 implementation.
- **Team 2 (Clean-Room Implementers):** Implemented all 75 `.cpp` modules from scratch in C++20 using only the Team-1 specifications, the public headers (`include/aw/*.hpp`), and public standards (Bluetooth Core Specification, RFC 7296, RFC 7748, RFC 8784, RFC 9370, RFC 9383, RFC 5961, FIPS 203, and OpenSSL 3.5+ EVP APIs), without access to third-party source repositories or git history.
- **Already-Original Modules:** `src/cli/{main,control_link,log_mirror,cli_utils}.{hpp,cpp}`, `src/platform/*`, `include/aw/app_store_budget.hpp`, `tools/*`, `docker/*`, and `.github/*` were authored originally for this project.
- **Fixtures & Test Vectors:** All 12 files in `tests/fixtures/` are independently synthesized (`0/12` SHA-256 overlap with external repositories; ML-KEM-1024 vectors were generated via OpenSSL 3.5+, and binary plists and `NSKeyedArchiver` fixtures were synthesized via Python `plistlib`). Custom unit-test crypto and codec vectors (`bplist`, `ike_*`, `hci`) were freshly generated independently via Python; standard test vectors in `tests/smp_crypto_test.cpp` (Bluetooth Core Vol 3 Part H Appendix D) and `tests/spake2_test.cpp` (RFC 9383 Appendix C) derive directly from public standards.
- **Automated Similarity Verification:** A deterministic 5-line normalized shingle audit across `src/`, `include/`, and `tests/` recorded `0` code-logic overlaps (only watchOS/iOS protocol capability UUID identifiers in `src/nano_registry_data.cpp`, which are wire-interoperability constants).

## File-Group Inventory

| Files / Area | Classification | Notes |
|---|---|---|
| `src/*.cpp` | Clean-Room C++20 + Public Standards | Protocol, crypto, transport, pairing, activation, IDS, and sync modules implemented from Team-1 specifications and public standards. |
| `src/cli/linux_hci_helpers.cpp`, `src/cli/session_probe.cpp` | Clean-Room C++20 + Public Standards | Linux HCI and session probing logic implemented from Team-1 specifications. |
| `include/aw/*.hpp` (except `app_store_budget.hpp`) | Clean-Room C++20 + Public Standards | Public module interfaces and wire-structure declarations paired with the clean-room `.cpp` modules. |
| `src/cli/{main,control_link,log_mirror,cli_utils}.{hpp,cpp}`, `src/cli/{linux_hci_helpers,session_probe}.hpp` | Independent / Original | Project-authored CLI entrypoint, control socket, log mirroring, and utilities. |
| `src/platform/*` | Independent / Original | Project-authored Linux BlueZ/HCI and macOS CoreBluetooth platform adapters. |
| `include/aw/app_store_budget.hpp` | Independent / Original | Project-authored App Store budget header. |
| `tools/*`, `docker/*`, `.github/*` | Independent / Original | Project-authored operational scripts, senders, hygiene checks, container definitions, and CI workflows. |
| `tests/*.cpp` | Independent / Original | Project-authored unit, integration, and fake-watch tests; `bplist`, `ike_*`, and `hci` use independently generated Python vectors, and `smp_crypto_test.cpp` / `spake2_test.cpp` use published standard vectors. |
| `tests/fixtures/*` (12 files) | Synthetic Clean-Room Fixtures | Independently synthesized ML-KEM-1024, binary plist, and `NSKeyedArchiver` test fixtures (`0/12` SHA-256 overlap with external repositories). |

## Verification Summary

- **Offline regression & sanitizers:** Verified across macOS AppleClang (Debug + ASan/UBSan), Linux Debian Trixie GCC 14.2 (Debug + ASan/UBSan, `-Werror`), ARM64 Release (`docker/Dockerfile.rpi-arm64`), and 25,000+ ASan/UBSan parser fuzz iterations (`tools/fuzz_parsers.cpp`).
- **Live hardware smoke test (Raspberry Pi Zero 2 W, `armv7l` / OpenSSL 3.5.9 -> Apple Watch Series 11 GPS `Watch7,18` / watchOS 26.2):** Verified end-to-end silent `resume` path through `HCI_CHANNEL_USER` BLE connection, stored `BondStore` AES-256-GCM LTK link encryption, `CompanionLink` v11, `terminusLink` ERTM normal pipe, `NRLink` prelude, Class-D and Class-C post-quantum (`X448` + `ML-KEM-768` + `EncryptedKeyID` + `Ed25519`) IKEv2, ESP Transport Mode, `LinkDirector` telemetry, `NWSC`, `IDS` control channel `Hello` exchange, `Urgent-C` / `Urgent-D` `IdsSocketPair` lanes, persistent auto-reconnect + RFC 5961 stale-flow reset, hardened `ControlLink` (`0600`) / `LogMirror` (`0600`), and live Apple Albert TLS connectivity (`test-https` HTTP 200).

## Licensing

This repository is distributed under the source-available **All Rights Reserved — Personal Non-Commercial Use Only** terms in [LICENSE](../LICENSE). For commercial licensing or acquisition inquiries, contact `moskvicheff@gmail.com`.
