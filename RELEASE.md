# rtl9 v0.5.2 — USB Wi-Fi for 9front amd64

Experimental userspace driver for the TP-Link TL-WN725N with **RTL8188EUS**
(USB `0bda:8179`). The tar archive includes the Plan 9 amd64 binary, source,
firmware, rc scripts and license notices.

## Changes since v0.4

- Connect by SSID. rtl9 ranks compatible access points by median beacon
  signal and tries the next candidate if association, WPA2 or DHCP fails.
  You can still select a specific BSSID.
- With `-route`, rtl9 adds a missing IPv4 default via the DHCP gateway,
  verifies it and checks every five seconds. Existing defaults stay in place.
- With a matching gateway, rtl9 writes the DHCP DNS server to an empty
  `/net/ndb` and refreshes the 9front connection and DNS services.
- Boot logs include the version, selected access point, route and DNS
  status, and first ARP and IPv4 packets.

On a ThinkPad L412, the connection stayed up while moving around a network
with three BSSIDs sharing one SSID. Selection runs when joining or reconnecting.
The driver does not implement live roaming.

## Install on 9front

Download **rtl9-0.5.2-plan9-amd64.tar** from Assets. The automatic GitHub
source archives omit the executable. Verify the SHA-256 checksum before use.

```rc
tar xf rtl9-0.5.2-plan9-amd64.tar
cd rtl9-0.5.2
```

**First run** on a machine without another default route

```rc
chmod +x rtl9
./rtl9 scan
./rtl9 -route wpa2 'Your SSID'
```

Leave rtl9 running and test the gateway from another window. To enable
automatic startup, stop the foreground driver with Delete, run
`rc install.rc 'Your SSID'` and reboot after the success message.

**Already using automatic startup?** Run `rc upgrade.rc` as the original
boot user from the extracted directory, then reboot. This preserves the
profile and boot hook and saves the previous binary as `rtl9.v051`.

[Setup and troubleshooting](https://github.com/larper31/rtl9/blob/v0.5.2/README.md) · [Инструкция на русском и откат](https://github.com/larper31/rtl9/blob/v0.5.2/README.txt)

## Limitations

TX is fixed at 1 Mbps. Saved profiles support 2.4 GHz WPA2-Personal with
CCMP. Long-running DHCP renewal and repeated reconnects need more testing.
The WPA2 code has not been independently audited. Keep `wifi.pmk` private.
