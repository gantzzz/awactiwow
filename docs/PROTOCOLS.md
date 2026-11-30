# Protocol Notes

These notes describe implemented message sequencing and observed behavior, not a complete or normative Apple protocol specification. Exact behavior may vary by watchOS build. Keep protocol fixtures synthetic and wire encodings unchanged unless independently validated.

## Pairing and activation

The Linux flow begins with BLE setup-advertisement discovery, opens the HCI user channel, and establishes the low-energy ACL/L2CAP path. Pairing exchanges use SMP and the CompanionLink bootstrap, followed by SPAKE2+ / IKE-family key establishment and encrypted session traffic. The flow commits and stores pairing state before activation/setup exchanges continue. Reconnect resumes from stored bond and companion identity state. See `src/` tests for offline codec coverage.

Cryptographic building blocks correspond to public standards where applicable: SPAKE2+ (RFC 9383), ML-KEM-768 (FIPS 203), IKEv2 (RFC 7296), and Bluetooth Core specifications for HCI, SMP and L2CAP. Their use in this project does not imply Apple protocol endorsement.

## App Store accountssync

The account sync flow uses IDS application messages and NSKeyedArchiver-compatible payload structures for inventory and add requests. Inspect mode is read-only; add mode uses correlated responses and read-back. The account identifier is private input and must never be logged. User authentication/password entry is completed on the Watch.

## BulletinDistributor

The notification sender encodes an AddBulletin request with `updateType=0` and `shouldPlayLightsAndSirens=1`. The tested `publicationDate` is protobuf field 18; `replyToken` is field 43. The `com.apple.private.alloy.bulletindistributor` application is routed strictly on IDS class `c`; its settings application is routed on class `d` only. The sender handles response type 9 (`DidPlayLightsAndSirens`) as an immediate playback report and includes SetSectionInfo setup.

The self-test uses offline golden vectors and a mock UNIX-socket peer. It is not a substitute for new hardware validation.
