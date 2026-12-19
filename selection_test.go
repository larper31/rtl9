package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBeaconPower(t *testing.T) {
	for _, tc := range []struct {
		rate, sq, gain byte
		high           bool
		want           int
	}{
		{0, 0, 0xaa, false, -42}, {3, 0, 0x52, false, -26}, {1, 0, 0x52, true, -20},
		{0, 0, 0x7c, true, -94}, {4, 120, 0, false, -50}, {11, 122, 0, false, -49},
		{0, 0, 0, false, 0}, {0, 0, 255, false, 0}, {11, 0, 0, false, 0},
	} {
		phy := []byte{0, 0, 0, 0, tc.sq, tc.gain}
		if got := beaconPower(tc.rate, phy, tc.high); got != tc.want {
			t.Errorf("%+v: got %d", tc, got)
		}
	}
	if beaconPower(0, nil, false) != 0 {
		t.Fatal("short PHY")
	}
}

func TestBeaconPowerRX(t *testing.T) {
	var d radio
	f := make([]byte, 36)
	f[0] = 128
	a := rxPacket(f, 0)
	a[29] = 0xaa
	a[10] = 2
	b := rxPacket(f, 0)
	b[12], b[28] = 4, 100
	var got []int
	record := func([]byte) { got = append(got, d.beaconDBM) }
	d.frames(append(append(a, make([]byte, 128-len(a))...), b...), record)
	b[3] &^= 4
	d.frames(b, record)
	if len(got) != 3 || got[0] != -42 || got[1] != -60 || got[2] != 0 {
		t.Fatal(got)
	}
}

func testAP(id byte, ch int) network {
	return network{id: mac{2, 0, 0, 0, 0, id}, ch: ch, ssid: "test", rsn: stationRSN[2:], rates: []byte{0x82}, privacy: true}
}

func TestRankAndRetry(t *testing.T) {
	seen := make(scanResults)
	a, b, c := testAP(1, 1), testAP(2, 1), testAP(3, 6)
	for _, dbm := range []int{-78, -15, -75} {
		seen.record(a, 1, dbm)
	}
	for _, dbm := range []int{-41, -44, -43} {
		seen.record(b, 1, dbm)
	}
	seen.record(c, 6, -52)
	seen.record(testAP(4, 1), 1, 0)
	seen.record(testAP(5, 11), 10, -10)
	seen.record(testAP(6, 13), 13, -9)
	open := testAP(7, 1)
	open.privacy = false
	open.rsn = nil
	seen.record(open, 1, -10)
	other := testAP(8, 1)
	other.ssid = "other"
	seen.record(other, 1, -15)
	list := seen.ranked("test", "")
	if len(list) != 4 || list[0].id != b.id || list[1].id != c.id || list[2].id != a.id || list[2].median() != -75 || list[3].n != 0 {
		t.Fatal(list)
	}
	if pinned := seen.ranked("test", a.id.String()); len(pinned) != 1 || pinned[0].id != a.id {
		t.Fatal(pinned)
	}
	tries := 0
	picked, l := connectBest(list, func(n network) (lease, error) {
		tries++
		if n.id == b.id {
			return lease{}, errors.New("DHCP timed out")
		}
		return lease{seconds: 120}, nil
	})
	if tries != 2 || picked.id != c.id || l.seconds != 120 {
		t.Fatal(tries, picked, l)
	}
	mustFail(t, func() { connectBest(list, func(network) (lease, error) { return lease{}, errors.New("rejected") }) })
}

func TestSelectionRejection(t *testing.T) {
	out, e := os.CreateTemp(t.TempDir(), "tx")
	if e != nil {
		t.Fatal(e)
	}
	defer out.Close()
	d := radio{ctrl: device(), self: mac{2, 1}, out: out, tx: []endpoint{{2, 512}}, rom: make([]byte, 64), ready: make(chan transfer, 4), free: make(chan []byte, 4)}
	d.wr(0x116, 2, rxBoundary)
	d.rom[16] = 20
	a := testAP(1, 1)
	push := func(fc byte, code byte) {
		f := make([]byte, 30)
		f[0] = fc
		copy(f[4:], d.self[:])
		copy(f[10:], a.id[:])
		copy(f[16:], a.id[:])
		if fc == 176 {
			f[26] = 2
			f[28] = code
		} else {
			f[24] = code
		}
		d.ready <- transfer{buf: rxPacket(f, 0), at: time.Now()}
	}
	key := series(32)
	push(176, 13)
	if _, err := d.attempt(a, key); err == nil || !strings.Contains(err.Error(), "status 13") {
		t.Fatal(err)
	}
	a = testAP(2, 1)
	push(176, 0)
	push(16, 0)
	push(0xc0, 6)
	if _, err := d.attempt(a, key); err == nil || !strings.Contains(err.Error(), "reason=6") {
		t.Fatal(err)
	}
	if d.sec != nil || !bytes.Equal(key, series(32)) {
		t.Fatal("session leaked or PMK cleared too early")
	}
	d.rom[16] = 0
	mustFail(t, func() { d.attempt(a, key) })
}

func TestMultiBeaconDiscover(t *testing.T) {
	d := radio{ctrl: device(), ready: make(chan transfer, 5), free: make(chan []byte, 5)}
	for _, v := range [][2]byte{{2, 0xcc}, {4, 0xaa}, {6, 0xab}, {4, 0xa9}, {2, 0xc9}} {
		f := make([]byte, 36)
		f[0], f[10], f[16], f[34] = 0x80, v[0], v[0], 17
		f = append(f, 0, 4, 't', 'e', 's', 't', 3, 1, 1, 1, 1, 0x82)
		f = append(f, stationRSN...)
		b := rxPacket(f, 0)
		b[29] = v[1]
		d.ready <- transfer{buf: b, at: time.Now().Add(time.Hour)}
	}
	list := d.discover(1, "test", "")
	if len(list) != 3 || list[0].id[0] != 4 || list[0].median() != -41 || list[1].id[0] != 6 || list[2].id[0] != 2 {
		t.Fatal(list)
	}
}
