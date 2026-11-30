# Troubleshooting

## Bluetooth controller recovery

On Raspberry Pi, a wedged onboard BCM43xx controller may need a controller/UART recovery rather than another application reconnect. `aw_activate.sh recover` is an explicit operator action and restarts Bluetooth services. GPIO 42 reset is disabled by default; set `RPI_GPIO_RESET=1` only when the hardware supports that reset path. Confirm `ADAPTER` before recovery.

## HCI user-channel ownership

The live session needs exclusive access to the adapter. Stop competing Bluetooth clients before pairing/resume. The launcher restarts `bluetooth.service` before opening the user channel; do not manually run a second HCI owner concurrently.

## Quiet or stalled ERTM/IDS traffic

A quiet interval is not always a disconnect. Observe the session log and ControlLink events; avoid aggressive timeouts or retrying a command on the same live link without understanding its state. The ERTM implementation tracks outstanding frames and session teardown/reconnect behavior. Preserve sanitized logs for diagnosis.

## Watch response / notification behavior

Watch display and haptic behavior depends on notification permissions, wrist detection, focus state, and app configuration. A type-9 response reports playback; it does not prove every notification was visibly read. This version uses the default icon rather than a custom section icon.

## Wi-Fi coexistence and CompanionLink

Keep the Pi and Watch near a stable Wi-Fi environment during experiments. GPS-only Watch models can use Wi-Fi directly; Bluetooth Internet Relay is not available in the tested configuration. Avoid changing multiple transport settings in a single run.

## Logs and privacy

Runtime files are private to the user. Before sharing diagnostics, remove Apple IDs, bond/identity files, real Bluetooth addresses, and raw HCI captures. Never attach `.awactiwow-*` state files to an issue.
