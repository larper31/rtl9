# rtl9

**USB Wi-Fi for 9front amd64** · v0.4 · experimental

rtl9 runs a TP-Link TL-WN725N (RTL8188EUS, USB `0bda:8179`) directly from
userspace. One Go binary contains the firmware, WPA2-Personal supplicant
and DHCPv4 client. It connects to the 9front IP stack through
`/net/ipifc` using `bind pkt`. No kernel rebuild is required.

[Release notes](RELEASE.md) · [Инструкция на русском](README.txt) · [Build](#build-from-source)

| Tested setup | Observed result |
| --- | --- |
| ThinkPad L412, 9front amd64, TL-WN725N | Passive scan, WPA2-PSK/CCMP, GTK update and DHCP on v0.3 |
| Internet access on v0.3 | DNS, ping and HTTPS download with hget |
| Boot on v0.4 | Automatic startup confirmed as `glenda` |

Other login accounts, long lease renewal and recovery after repeated
disconnects still need field tests. Check the USB ID before installing.
Adapters sold under the same product name can have different chipsets.

## Try it without installing

Download **rtl9-0.4-plan9-amd64.tar** from GitHub Releases. The generated
GitHub source archives do not include the executable. Extract it on 9front.

```rc
tar xf rtl9-0.4-plan9-amd64.tar
cd rtl9-0.4
chmod +x rtl9
./rtl9 probe
./rtl9 scan
./rtl9 wpa2 'Your SSID'
```

Leave this window open and ping the printed gateway in a second window.
Press Delete in the first window to stop. On a machine without another
default route, add `-route` before `wpa2` for internet access.

## Optional automatic startup

Use a local writable /cfg, a stable sysname and the same user at boot and
installation. Stop any previous rtl9 instance. Check cat /net/iproute first.
The boot service sets the default IPv4 route and may replace an existing
route without restoring it. Do not enable it alongside another uplink.

```rc
rc install.rc 'Your SSID'
```

Enter the password once at the hidden prompt. Use 8–63 printable ASCII
characters. The installer checks WPA2 and DHCP, saves a profile, then exits.
Reboot after the enabled message. For a foreground test before reboot use

```rc
./rtl9 -v -route auto /cfg/$sysname/rtl9/wifi.pmk
```

Only the boot service retries. It starts in the background from the
[9front terminal hook](https://github.com/9front/9front/blob/front/rc/bin/termrc)
in /cfg/$sysname/termrc. The installer appends one line and backs up an
existing hook as termrc.before-rtl9 if that backup is absent. Check custom
hooks for early exits. The supervisor retries after 10 seconds on exit,
including a missing adapter, deauthentication, expired lease or 30 seconds
without AP beacons or data. It cannot detect every upstream outage or
recover a wedged USB device. Only the latest attempt is logged.

```rc
cat /cfg/$sysname/rtl9/last.log
cat /net/iproute
ip/ping 1.1.1.1
ip/ping google.com
```

Disable by removing the marker and rebooting. An active session continues
until exit. To change network, disable first, reboot, move wifi.pmk to a
private backup outside the project, then run the installer again.

```rc
rm /cfg/$sysname/rtl9/enabled
```

## Security and limitations

Treat wifi.pmk as a password. It contains the SSID, last channel, BSSID and
an unencrypted 32-byte WPA2 PMK sufficient to join that network. Directory
mode 700, file mode 600. Never publish profiles or logs. Anyone with access
as the boot user or to disk snapshots may recover the key. Use a test network.
The WPA2 implementation has not received independent security review.

Auto mode scans channels 1–11 and tries the first compatible matching SSID
even if the channel or BSSID changed. No signal ranking or roaming. No open
fallback. For manual connections use ./rtl9 -route wpa2 'Your SSID' or
the channel and BSSID syntax in README.txt. Hidden networks, WPA3, mandatory
PMF, TKIP and IPv6 are unsupported. DNS configuration is left to 9front.

DHCP renews at T1, broadcasts at T2 and reconnects on expiration in boot
mode. See [RFC 2131 section 4.4.5](https://www.rfc-editor.org/rfc/rfc2131#section-4.4.5).
IPv4 now waits concurrently for USB and host traffic, removing a polling
delay of up to 25 ms per idle cycle. TX remains at 1 Mbps. Benchmark latency
and throughput on hardware before claiming a speedup.

## Build from source

Use Go 1.23 or later on Linux and run these commands before installation.

```sh
go test -race ./...
GOOS=plan9 GOARCH=amd64 go vet ./...
GOOS=plan9 GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o rtl9 .
```

See README.txt for Russian diagnostics and sources. ISC terms in LICENSE.
Retain GO-LICENSE and LICENCE.rtlwifi_firmware.txt with distributions.
