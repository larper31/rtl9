package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBulkSetup(t *testing.T) {
	m := device()
	d := radio{ctrl: m, root: filepath.Join(t.TempDir(), "ep8")}
	d.identify()
	d.configureUSB()
	d.configureUSB()
	if m.selected != 1 {
		t.Fatal("configuration reset")
	}
	m.config = 2
	mustFail(t, d.configureUSB)
	if m.selected != 1 {
		t.Fatal("overrode another configuration")
	}
	d.checkIN()
	if m.cleared != 0 {
		t.Fatal("unnecessary CLEAR_FEATURE")
	}
	if err := os.Mkdir(d.root+".1", 0700); err != nil {
		t.Fatal(err)
	}
	path := d.root + ".1/ctl"
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	m.halt = 1
	d.checkIN()
	if m.cleared != 1 || m.halt != 0 || info(path) != "clrhalt" {
		t.Fatal("halt recovery")
	}
}

func TestHardwareStats(t *testing.T) {
	m := device()
	d := radio{ctrl: m}
	m.reg[0x667] = 0x90
	for i := range m.hw {
		m.hw[i] = uint32(i + 0x80000)
	}
	if v := d.rxCounters(); v != [5]uint32{0x80006, 0x80007, 0x80002, 0x80003, 0x8000f} || m.reg[0x667] != 0x90 {
		t.Fatal(v)
	}
}

func rxPacket(f []byte, shift int) []byte {
	b := make([]byte, 56+shift)
	le.PutUint32(b, 0x34040000|uint32(shift)<<24|uint32(len(f)))
	b[10] = 1
	return append(b, f...)
}

func TestRXOffsetsAndDrops(t *testing.T) {
	f := make([]byte, 36)
	f[0], f[16], f[34] = 0x80, 2, 1
	f = append(f, 0, 3, 'l', 'a', 'b', 3, 1, 6)
	d := radio{}
	got := 0
	valid := func(p []byte) {
		a, ok := beacon(p, 1)
		if !bytes.Equal(p, f) || !ok || a.ssid != "lab" || a.ch != 6 {
			t.Fatal("bad offset")
		}
		got++
	}
	for i := 0; i < 4; i++ {
		b := rxPacket(f, i)
		b[10] = 0
		d.frames(b, valid)
	}
	for _, report := range []byte{1, 2, 3} {
		b := rxPacket(f, 3)
		b[13] = report << 6
		b[10] = 2
		d.frames(append(b[:len(b):len(b)], append(make([]byte, 128-len(b)), rxPacket(f, 2)...)...), valid)
	}
	for _, bits := range []byte{0x40, 0x80} {
		b := rxPacket(f, 0)
		b[1] |= bits
		d.frames(b, valid)
	}
	d.frames(nil, valid)
	d.frames(rxPacket(f, 3)[:60], valid)
	d.frames(make([]byte, 24), valid)
	d.frames(rxPacket(f[:16], 0), valid)
	s := d.stats
	if got != 7 || s.beacons != 7 || s.crc != 1 || s.icv != 1 || s.reports != 3 || s.short != 1 || s.invalid != 1 || s.truncated != 2 {
		t.Fatal(s)
	}
}

type scriptedIN []transfer

func (r *scriptedIN) Read(b []byte) (int, error) {
	if len(*r) == 0 {
		return 0, io.EOF
	}
	x := (*r)[0]
	*r = (*r)[1:]
	return copy(b, x.buf), x.err
}

func TestUSBReadLoop(t *testing.T) {
	d := radio{}
	r := scriptedIN{{err: errors.New("request timed out")}, {err: io.EOF}, {buf: rxPacket(make([]byte, 24), 1)}, {err: errors.New("detached")}}
	stop := d.startReader(&r)
	defer stop()
	got := 0
	read := func() { d.receive(func([]byte) { got++ }) }
	for d.stats.reads < 3 {
		read()
	}
	if d.stats.timeouts != 1 || d.stats.empty != 1 || got != 1 {
		t.Fatal(d.stats)
	}
	mustFail(t, func() {
		for d.stats.reads < 4 {
			read()
		}
	})
}

func TestStaleRead(t *testing.T) {
	d := radio{ready: make(chan transfer, 1), free: make(chan []byte, 1), since: time.Now()}
	d.ready <- transfer{buf: rxPacket(make([]byte, 24), 0), at: d.since.Add(-time.Millisecond)}
	d.receive(func([]byte) { t.Fatal("old channel") })
	if d.stats.stale != 1 || len(d.free) != 1 {
		t.Fatal(d.stats)
	}
}

func FuzzRX(f *testing.F) {
	f.Add(rxPacket(make([]byte, 36), 3))
	f.Add([]byte{1, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		var d radio
		d.frames(b, func(p []byte) {
			if len(p) < 24 || len(p) > 4096 {
				t.Fatal(len(p))
			}
			beacon(p, 6)
		})
	})
}

func TestDiscoverBeacon(t *testing.T) {
	// Complete a targeted scan using a transfer with PHY info, a nonzero
	// shift, an adjacent-channel beacon and a valid target in one aggregate.
	m := device()
	d := radio{ctrl: m, ready: make(chan transfer, 1), free: make(chan []byte, 1)}
	f := make([]byte, 36)
	f[0], f[16], f[34] = 0x80, 2, 17
	f = append(f, 0, 3, 'l', 'a', 'b', 3, 1, 5)
	b := rxPacket(f, 2)
	b[10] = 2
	f[len(f)-1] = 6
	f = append(f, stationRSN...)
	b = append(b, make([]byte, 128-len(b))...)
	b = append(b, rxPacket(f, 3)...)
	d.ready <- transfer{buf: b, at: time.Now().Add(time.Hour)}
	a := d.discover(6, "lab", "02:00:00:00:00:00")[0]
	if !compatible(a.rsn) || !a.privacy || a.ch != 6 || d.stats.beacons != 2 || d.stats.offChannel != 1 {
		t.Fatal(a, d.stats)
	}
}

// Lengths and descriptor words from the TL-WN725N / 9front log.
// The bodies are synthetic, no captured payload is required.
func TestSingleTransfer88E(t *testing.T) {
	for _, tc := range []struct {
		size     int
		dw0, dw2 uint32
		fc       uint16
	}{
		{322, 0x8404010a, 0x0060093f, 0x0080},
		{350, 0x84040126, 0x00600af2, 0x0080},
		{80, 0x84040018, 0x00600613, 0x1148},
		{159, 0x8c040067, 0x00700c4c, 0x4208},
	} {
		b := make([]byte, tc.size)
		le.PutUint32(b, tc.dw0)
		le.PutUint32(b[8:], tc.dw2)
		le.PutUint16(b[56:], tc.fc)
		d := radio{}
		calls := 0
		d.frames(b, func(f []byte) {
			calls++
			if len(f) != tc.size-56 || le.Uint16(f) != tc.fc {
				t.Fatal(tc)
			}
		})
		if calls != 1 || d.stats.desc != 1 || d.stats.truncated != 0 {
			t.Fatal(tc, d.stats)
		}
		d.frames(b[:len(b)-1], func([]byte) { t.Fatal("truncated packet accepted") })
		if d.stats.truncated != 1 {
			t.Fatal("missing truncation")
		}
	}
}

func TestOffChannelListing(t *testing.T) {
	seen := make(scanResults)
	a := network{ch: 1, id: mac{2}, ssid: "lab"}
	seen.record(a, 2, 0)
	if seen[a.id].onChannel || seen[a.id].ch != 1 {
		t.Fatal(seen)
	}
	seen.record(a, 1, 0)
	a.ch = 5
	seen.record(a, 3, 0)
	if len(seen) != 1 || !seen[a.id].onChannel || seen[a.id].ch != 1 {
		t.Fatal(seen)
	}
}
