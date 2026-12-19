package main

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"time"
)

type mac [6]byte

func (a mac) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5])
}

type network struct {
	ssid    string
	ch      int
	id      mac
	privacy bool
	caps    uint16
	rsn     []byte
	rates   []byte
}

func beacon(f []byte, ch int) (network, bool) {
	var a network
	if len(f) < 36 || f[0] != 128 || f[1]&3 != 0 {
		return a, false
	}
	a.id = mac(f[16:22])
	a.ch = ch
	a.caps = le.Uint16(f[34:])
	a.privacy = a.caps&16 != 0
	if a.id == (mac{}) || a.id[0]&1 != 0 || a.caps&3 != 1 {
		return a, false
	}
	got := false
	for b := f[36:]; len(b) > 0; {
		if len(b) < 2 || int(b[1])+2 > len(b) {
			return a, false
		}
		t, n := b[0], int(b[1])
		v := b[2 : 2+n]
		b = b[2+n:]
		switch t {
		case 0:
			if got || n > 32 {
				return a, false
			}
			a.ssid = string(v)
			got = true
		case 1, 50:
			for _, r := range v {
				switch r & 127 {
				case 2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108:
					if len(a.rates) < 12 {
						a.rates = append(a.rates, r)
					}
				}
			}
		case 3:
			if n == 1 {
				a.ch = int(v[0])
			}
		case 48:
			a.rsn = bytes.Clone(v)
			a.privacy = true
		case 221:
			if bytes.HasPrefix(v, []byte{0, 80, 242, 1}) {
				a.privacy = true
			}
		}
	}
	return a, got && a.ch >= 1 && a.ch <= 13
}

type observation struct {
	network
	onChannel bool
	samples   [15]int
	n         int
}

type scanResults map[mac]observation

// A beacon can reach USB after a retune. Use its advertised channel for
// listing only. Prefer a direct observation and never join off-channel.
func (seen scanResults) record(a network, tuned, dbm int) {
	prev, known := seen[a.id]
	on := a.ch == tuned
	if !known || on && !prev.onChannel {
		prev = observation{network: a, onChannel: on}
	}
	if on && a.ch == prev.ch && a.ssid == prev.ssid && dbm < 0 && prev.n < len(prev.samples) {
		prev.samples[prev.n] = dbm
		prev.n++
	}
	seen[a.id] = prev
}

func (seen scanResults) print() {
	list := make([]observation, 0, len(seen))
	for _, a := range seen {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].ch != list[j].ch {
			return list[i].ch < list[j].ch
		}
		return bytes.Compare(list[i].id[:], list[j].id[:]) < 0
	})
	for _, a := range list {
		sec := "open"
		if a.privacy {
			sec = "protected"
			if compatible(a.rsn) {
				sec = "WPA2-PSK"
			}
		}
		note := ""
		if !a.onChannel {
			note = "  (off-channel)"
		}
		fmt.Printf("%2d  %s  %-9s  %q%s  %s\n", a.ch, a.id, sec, a.ssid, note, a.signal())
	}
}

func (d *radio) discover(wanted int, ssid string, bssid string) []observation {
	d.stage = "passive scan"
	seen := make(scanResults)
	defer seen.print()
	// Writing to a full rio window can block a whole dwell interval.
	// Collect the bounded per-channel trace before writing the network list.
	if d.debug {
		var log bytes.Buffer
		d.trace = &log
		defer func() { d.trace = nil; log.WriteTo(os.Stderr) }()
	}
	var matched bool
	var bytes, beacons, desc, timeouts, rejected, offChannel int
	for ch := 1; ch <= 13; ch++ {
		if ssid != "" && ch > 11 {
			break
		}
		if wanted != 0 && ch != wanted {
			continue
		}
		d.tune(ch)
		var before [5]uint32
		if d.debug {
			before = d.rxCounters()
		}
		d.stats = rxStats{}
		d.since = time.Now()
		dwell := 550 * time.Millisecond
		if wanted != 0 {
			dwell = 2500 * time.Millisecond
		}
		end := d.since.Add(dwell)
		for time.Now().Before(end) {
			d.receive(func(f []byte) {
				if f[0] != 0x80 {
					return
				}
				a, ok := beacon(f, ch)
				if !ok {
					d.stats.rejected++
					if d.stats.rejected <= 2 {
						d.log("ch=%d rejected beacon len=%d fc=%04x", ch, len(f), le.Uint16(f))
					}
					return
				}
				if a.ch != ch {
					d.stats.offChannel++
					if d.stats.offChannel <= 2 {
						d.log("ch=%d beacon advertises ch=%d", ch, a.ch)
					}
					if wanted == 0 && ssid == "" {
						seen.record(a, ch, d.beaconDBM)
					}
					return
				}
				seen.record(a, ch, d.beaconDBM)
				if bssid != "" && matchesAP(a, ssid, bssid) {
					matched = true
				}
			})
			if matched {
				break
			}
		}
		s := d.stats
		d.log("ch=%d %s", ch, s)
		if d.debug {
			after := d.rxCounters()
			for i := range after {
				after[i] = (after[i] - before[i]) & 0xfffff
			}
			d.log("ch=%d HW CCK_OK=%d CCK_FAIL=%d OFDM_OK=%d OFDM_FAIL=%d FULL_DROP=%d", ch, after[0], after[1], after[2], after[3], after[4])
			d.dumpDMA()
		}
		if matched {
			break
		}
		bytes += s.bytes
		desc += s.desc
		timeouts += s.timeouts
		beacons += s.beacons
		rejected += s.rejected
		offChannel += s.offChannel
	}
	if ssid != "" {
		list := seen.ranked(ssid, bssid)
		if len(list) > 0 {
			return list
		}
		fail("no compatible AP matching selection (bytes=%d desc=%d beacons=%d, try -v)", bytes, desc, beacons)
	}
	if len(seen) == 0 {
		fail("no usable beacons (bytes=%d timeout=%d desc=%d beacons=%d rejected=%d offchan=%d, try -v)", bytes, timeouts, desc, beacons, rejected, offChannel)
	}
	return nil
}
func descriptor(f []byte, packet int) []byte {
	// A padding unit prevents exact multiples of the USB max packet size.
	pad := 0
	if (len(f)+32)%packet == 0 {
		pad = 8
	}
	b := make([]byte, 32+pad+len(f))
	le.PutUint32(b, 0x8c200000|uint32(len(f)))
	q := uint32(0x61200)
	if f[0]&12 == 8 {
		q = 0x60000
		le.PutUint32(b[8:], 1<<16)
	}
	le.PutUint32(b[4:], q|uint32(pad/8)<<26)
	le.PutUint16(b[14:], le.Uint16(f[22:])>>4)
	le.PutUint32(b[16:], 0x100) // driver-selected CCK 1 Mbps, software sequence
	var sum uint16
	for i := 0; i < 28; i += 2 {
		sum ^= le.Uint16(b[i:])
	}
	le.PutUint16(b[28:], sum)
	copy(b[32+pad:], f)
	return b
}
func (d *radio) header(t byte, dst mac) []byte {
	h := make([]byte, 24)
	h[0] = t
	if t == 8 {
		h[1] = 1
	}
	copy(h[4:], d.ap[:])
	copy(h[10:], d.self[:])
	copy(h[16:], dst[:])
	d.seq++
	le.PutUint16(h[22:], d.seq<<4)
	return h
}
func (d *radio) send(f []byte) {
	if f[0] == 8 {
		write(d.dataout, descriptor(f, d.tx[len(d.tx)-1].size))
	} else {
		write(d.out, descriptor(f, d.tx[0].size))
	}
}
func (d *radio) fromAP(f []byte) bool {
	return len(f) >= 24 && mac(f[10:]) == d.ap && mac(f[4:]) == d.self
}
func (d *radio) exchange(t, reply byte, body []byte) {
	for attempt := 0; attempt < 4; attempt++ {
		d.log("%s attempt=%d", d.stage, attempt+1)
		d.send(append(d.header(t, d.ap), body...))
		end := time.Now().Add(650 * time.Millisecond)
		for time.Now().Before(end) {
			ok := false
			d.receive(func(f []byte) {
				if len(f) < 30 || !d.fromAP(f) || f[0] != reply || mac(f[16:]) != d.ap {
					return
				}
				ix := 26
				if reply == 176 {
					if le.Uint16(f[24:]) != 0 || le.Uint16(f[26:]) != 2 {
						return
					}
					ix = 28
				}
				if rc := le.Uint16(f[ix:]); rc != 0 {
					apFail("AP rejected request, status %d", rc)
				}
				d.log("%s reply status=0", d.stage)
				ok = true
			})
			if ok {
				return
			}
		}
	}
	apFail("no response from AP")
}
func (d *radio) join(a network) {
	if !hasCCK(a.rates) {
		fail("AP does not advertise 1 Mbps")
	}
	d.ap = a.id
	d.stage = "station"
	d.station(a.ch)
	d.stage = "authentication"
	d.exchange(176, 176, []byte{0, 0, 1, 0, 0, 0})
	d.stage = "association"
	req := []byte{1, 0, 10, 0, 0, byte(len(a.ssid))}
	req = append(req, a.ssid...)
	n := min(len(a.rates), 8)
	req = append(req, 1, byte(n))
	req = append(req, a.rates[:n]...)
	if n < len(a.rates) {
		req = append(req, 50, byte(len(a.rates)-n))
		req = append(req, a.rates[n:]...)
	}
	if a.privacy {
		req[0] |= 16
		req = append(req, stationRSN...)
	}
	d.exchange(0, 16, req)
	fmt.Println("associated")
}
func hasCCK(r []byte) bool {
	for _, v := range r {
		if v&127 == 2 {
			return true
		}
	}
	return false
}
func (d *radio) transmit(dst mac, kind uint16, p []byte) {
	b := append(d.header(8, dst), 0xaa, 0xaa, 3, 0, 0, 0, byte(kind>>8), byte(kind))
	b = append(b, p...)
	if d.sec != nil {
		b = d.sec.seal(b)
	}
	d.send(b)
}
func (d *radio) payload(f []byte, fn func(mac, uint16, []byte)) {
	if len(f) < 24 || mac(f[10:]) != d.ap {
		return
	}
	if (f[0] == 0xa0 || f[0] == 0xc0) && d.fromAP(f) {
		if len(f) >= 26 && f[1]&64 == 0 {
			apFail("AP disconnected fc=%02x reason=%d", f[0], le.Uint16(f[24:]))
		}
		apFail("AP disconnected")
	}
	if f[0] != 8 && f[0] != 0x88 || f[1]&0x87 != 2 || f[22]&15 != 0 {
		return
	}
	if mac(f[4:]) != d.self && f[4]&1 == 0 {
		return
	}
	start := 24
	if f[0] == 0x88 {
		start = 26
	}
	if d.sec != nil {
		plain := d.sec.open(f, start)
		if plain == nil {
			return
		}
		f = append(f[:start:start], plain...)
	} else if f[1]&64 != 0 {
		return
	}
	if len(f) < start+8 || !bytes.Equal(f[start:start+6], []byte{0xaa, 0xaa, 3, 0, 0, 0}) {
		return
	}
	kind := be.Uint16(f[start+6:])
	if d.sec != nil && kind == 0x888e {
		// Do not accept forwarded EAPOL or group-addressed data as
		// authenticator messages. CCMP was verified above.
		if d.fromAP(f) && mac(f[16:]) == d.ap {
			d.rekey(f[start+8:])
		}
		return
	}
	fn(mac(f[16:]), kind, f[start+8:])
}

func matchesAP(a network, ssid, bssid string) bool {
	if ssid == "" || ssid != a.ssid {
		return false
	}
	if bssid != "" {
		return a.id.String() == bssid
	}
	return a.privacy && compatible(a.rsn) && hasCCK(a.rates)
}
