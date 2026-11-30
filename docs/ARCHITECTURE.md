# Architecture

## Components

- `src/` contains C++20 protocol codecs, cryptographic state machines, pairing/session orchestration, and platform discovery/transport adapters.
- `awactiwow` provides offline decoding/status and, on Linux, the HCI user-channel session path.
- `tools/aw_activate.sh` manages an operator-run session and its private runtime files.
- `tools/awctl.py` is a control socket client. `tools/bulletin_send.py` provides a BulletinDistributor sender and local RPC daemon.

## Session topology

```text
Watch <-> BLE HCI/L2CAP <-> awactiwow
                                 |
                                 +-- private UNIX ControlLink <-> awctl.py
                                 |                           <-> bulletin_send.py
                                 +-- protocol stages: pairing / activation / reconnect / IDS
```

ControlLink is created only for live `control` or `resume` sessions, not for `status` or help. Runtime paths should be private to the current user. The control socket is optional via `AW_CTL_SOCKET` (empty disables it); a CLI override is available with `--control-socket PATH`.

## Source layout

- `src/platform/`: OS-specific discovery and host transport.
- `src/`: reusable codecs and protocol/state-machine modules.
- `src/cli/`: CLI entrypoint and live session orchestration (`main`, `control_link`, `log_mirror`, `cli_utils`, `linux_hci_helpers`, `session_probe`).
- `tests/`: offline protocol and CLI tests; they do not connect to a Watch.
- `tools/`: operator scripts and offline sender self-test.

The data plane and protocol encodings are intentionally separate from tooling. Changing deployment scripts or CLI presentation must not alter wire-format behavior.
