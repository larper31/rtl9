package main

import (
	"bytes"
	"fmt"
	"os"
	"sort"
)

// RTL8188E PHY status, as in OpenBSD rtwn_r88e_get_rssi.
// Zero is reserved for an absent or unusable measurement.
func beaconPower(rate byte, phy []byte, highPower bool) int {
	if len(phy) < 6 {
		return 0
	}
	if rate > 3 {
		if phy[4] == 0 || phy[4] >= 220 {
			return 0
		}
		return int(phy[4]>>1) - 110
	}
	gain := phy[5]
	if gain == 0 || gain == 255 {
		return 0
	}
	lna, vga := gain>>5, int(gain&31)
	if vga > 27 {
		return -94
	}
	offsets := [8]int{20, 14, 10, -4, -16, -22, -38, -40}
	dbm := offsets[lna] - 2*vga
	if highPower && lna == 2 {
		dbm += 6
	}
	return min(-1, dbm)
}

func (a observation) median() int {
	if a.n == 0 {
		return 0
	}
	samples := a.samples
	sort.Ints(samples[:a.n])
	return (samples[(a.n-1)/2] + samples[a.n/2]) / 2
}

func (a observation) signal() string {
	if a.n == 0 {
		return "RSSI=?"
	}
	return fmt.Sprintf("RSSI=%ddBm n=%d", a.median(), a.n)
}

// Only compare APs with matching SSID and security on their actual channel.
// Prefer a measured signal, then its median, sample count and stable BSSID.
func (seen scanResults) ranked(ssid, bssid string) []observation {
	var list []observation
	for _, a := range seen {
		if a.onChannel && a.ch >= 1 && a.ch <= 11 && matchesAP(a.network, ssid, bssid) {
			list = append(list, a)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		x, y := list[i], list[j]
		if (x.n == 0) != (y.n == 0) {
			return x.n > 0
		}
		if x.median() != y.median() {
			return x.median() > y.median()
		}
		if x.n != y.n {
			return x.n > y.n
		}
		return bytes.Compare(x.id[:], y.id[:]) < 0
	})
	return list
}

// Only retry failures attributed to the AP. USB and local errors remain fatal.
type apError struct{ error }

func apFail(format string, args ...any) {
	panic(fault{apError{fmt.Errorf(format, args...)}})
}

func (d *radio) clearSession() {
	if d.sec != nil {
		d.sec.erase()
		d.sec = nil
	}
}

func (d *radio) attempt(a network, master []byte) (l lease, err error) {
	defer func() {
		if v := recover(); v != nil {
			f, ok := v.(fault)
			if !ok {
				panic(v)
			}
			if _, ok := f.error.(apError); !ok {
				panic(v)
			}
			d.clearSession()
			err = fmt.Errorf("%s: %v", d.stage, f)
		}
	}()
	d.join(a)
	if master != nil {
		// negotiate clears its input. Keep the original for other BSSIDs.
		key := bytes.Clone(master)
		defer clear(key)
		d.handshake(a, key)
	}
	return d.dhcp(), nil
}

func connectBest(list []observation, try func(network) (lease, error)) (network, lease) {
	for i, a := range list {
		fmt.Printf("try AP %d/%d %s ch=%d %s\n", i+1, len(list), a.id, a.ch, a.signal())
		l, err := try(a.network)
		if err == nil {
			fmt.Printf("selected AP %s ch=%d %s\n", a.id, a.ch, a.signal())
			return a.network, l
		}
		fmt.Fprintf(os.Stderr, "AP %s failed: %v\n", a.id, err)
	}
	fail("all %d AP attempts failed", len(list))
	return network{}, lease{}
}
