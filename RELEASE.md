# rtl9 v0.4 — USB Wi-Fi for 9front amd64

Experimental release for the TP-Link TL-WN725N with **RTL8188EUS**
(`0bda:8179`). Tested on a ThinkPad L412. The archive includes the Plan 9
amd64 executable, source, rc scripts, Realtek firmware and license notices.

## Changes since 0.3

- Connect by SSID across channels 1–11 without entering a BSSID.
- Save a WPA2 profile after a successful handshake and DHCP exchange.
- Start at boot and retry 10 seconds after the driver exits.
- Renew DHCP leases and rebind before expiry.
- Handle outgoing IP packets without waiting for the USB polling interval.

## Getting started

Download `rtl9-0.4-plan9-amd64.tar` and its SHA-256 file. On 9front run

```rc
tar xf rtl9-0.4-plan9-amd64.tar
cd rtl9-0.4
chmod +x rtl9
./rtl9 scan
./rtl9 wpa2 'Your SSID'
```

See README.md for default routing, boot installation and rollback.

## Known limitations

TX is fixed at 1 Mbps. Only 2.4 GHz WPA2-Personal CCMP is supported for
saved profiles. The boot service changes the default route. The saved
PMK grants network access and must stay private. The WPA2 implementation
has not been independently audited.

Boot was confirmed under glenda. Long-running DHCP renewal, reconnect
behavior and startup under other accounts still need testing. Please
redact SSIDs, MAC addresses and IP addresses from diagnostic reports.
Never attach wifi.pmk or a passphrase.
