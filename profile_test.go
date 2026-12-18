package main

import (
	"bytes"
	"os"
	"testing"
	"time"
)

func TestProfile(t *testing.T) {
	path := t.TempDir() + "/test.pmk"
	a := network{ssid: "test ' $x", ch: 11, id: mac{2, 3, 4, 5, 6, 7}}
	k := bytes.Repeat([]byte{9}, 32)
	saveProfile(path, a, k)
	mustFail(t, func() { saveProfile(path, a, make([]byte, 32)) })
	n, b := loadProfile(path)
	if n.ssid != a.ssid || n.id != a.id || n.ch != 11 || !bytes.Equal(k, b) {
		t.Fatal("profile round trip")
	}
	check(os.Chmod(path, 0644))
	mustFail(t, func() { loadProfile(path) })
	check(os.Chmod(path, 0600))
	for _, data := range [][]byte{nil, make([]byte, 50), make([]byte, 80)} {
		check(os.WriteFile(path, data, 0600))
		mustFail(t, func() { loadProfile(path) })
	}
}

func TestAutoAP(t *testing.T) {
	a := network{ssid: "test", privacy: true, rsn: stationRSN[2:], rates: []byte{0x82}}
	if !matchesAP(a, "test", "") || matchesAP(a, "other", "") {
		t.Fatal("SSID matching")
	}
	a.privacy = false
	if matchesAP(a, "test", "") {
		t.Fatal("open fallback")
	}
}
func TestRenewal(t *testing.T) {
	l := lease{addr: 0xc0a80109, server: 0xc0a80101, seconds: 3600}
	for _, broadcast := range []bool{false, true} {
		p := dhcpPacket(mac{2}, 39, l, true, broadcast)
		dst := l.server
		if broadcast {
			dst = 0xffffffff
		}
		if get(p[12:]) != l.addr || get(p[16:]) != dst || get(p[40:]) != l.addr || p[38] != 0 || sum(p[:20]) != 0 || !bytes.Equal(p[268:272], []byte{53, 1, 3, 61}) {
			t.Fatal("invalid renewal")
		}
	}
	start := time.Now()
	for _, v := range [][4]uint32{{0, 0, 1800, 3150}, {50, 90, 50, 90}, {100, 80, 1800, 3150}} {
		l.t1, l.t2 = v[0], v[1]
		a, b, c := deadlines(start, l)
		if a.Sub(start) != time.Duration(v[2])*time.Second || b.Sub(start) != time.Duration(v[3])*time.Second || c.Sub(start) != time.Hour {
			t.Fatal(v)
		}
	}
}
