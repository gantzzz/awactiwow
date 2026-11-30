# Security and privacy

This project is research software, not a finished activation tool. Only work
with devices that you own or are authorized to configure. It does not bypass
Activation Lock, provision Apple Accounts, or grant account access.

Never commit PINs, Apple credentials, pairing and bond records, private keys,
raw HCI logs, device addresses, firmware images or personal activation payloads.
Discovery output may contain identifying information and should not be shared
without redaction. The ignore rules are a convenience, not a security boundary. Runtime UNIX sockets and logs should remain in a user-private directory. Do not attach `.awactiwow-*` files or raw HCI captures to public issues.

## Reporting

Report suspected vulnerabilities privately to `moskvicheff@gmail.com` before public disclosure. Include only the minimum sanitized information needed to reproduce the issue. Do not include Apple IDs, real Bluetooth addresses, account files, bond keys, or raw captures.

Physical testing must be separately coordinated with whoever is using the watch
or adapter. The offline test suite does not interact with any Bluetooth device.
