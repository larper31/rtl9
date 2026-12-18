package main

import (
	"bytes"
	"crypto/aes"
	"os"
	"testing"
)

// Synthetic RSN GTK exchange computed with Python hmac and cryptography.
const (
	g1Hex      = "0203007f02138200100000000000000003000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000005c121799b801828fda38979a64542d6f0020fb8c206a46eb03b23fcc87d7bea23f2fe64203f07ecfa1a97b77171f8cd658f1"
	g2Hex      = "0203005f0203020000000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d5a755b47d573e4d52ce5979ad12df120000"
	g1RetryHex = "0203007f02138200100000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000005b0c77c58863c7ca8f5ffcde13396f760020fb8c206a46eb03b23fcc87d7bea23f2fe64203f07ecfa1a97b77171f8cd658f1"
	badWrapHex = "0203007f02138200100000000000000005000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000004b4fca78fd3e215fabad1f8e4d22f3e70020fb8c206a46eb03b23fcc87d7bea23f2fe64203f07ecfa1a97b77171f8cd658f0"
)

func testStation(t *testing.T) *radio {
	t.Helper()
	fd, err := os.CreateTemp(t.TempDir(), "tx")
	if err != nil {
		t.Fatal(err)
	}
	s := &session{tk: series(16), gtk: bytes.Repeat([]byte{123}, 16), gid: 1, master: series(32), control: series(32), replay: 2, rsn: stationRSN[2:], tx: 31}
	t.Cleanup(func() { fd.Close(); s.erase() })
	return &radio{self: mac{2, 1, 2, 3, 4, 5}, ap: mac{2, 1, 2, 3, 4, 6}, tx: []endpoint{{2, 512}}, dataout: fd, sec: s}
}

func TestGroupRekey(t *testing.T) {
	d := testStation(t)
	s := d.sec
	ap := session{tk: series(16)}
	send := func(p []byte, src mac) {
		h := make([]byte, 24)
		h[0], h[1] = 8, 2
		copy(h[4:], d.self[:])
		copy(h[10:], d.ap[:])
		copy(h[16:], src[:])
		f := append(h, 0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e)
		d.payload(ap.seal(append(f, p...)), func(mac, uint16, []byte) { t.Fatal("EAPOL reached IP") })
	}
	g1 := unhex(g1Hex)
	for i := range g1 {
		send(g1[:i], d.ap)
	}
	send(g1, mac{2, 7})
	bad := bytes.Clone(g1)
	bad[83] ^= 1
	send(bad, d.ap)
	send(unhex(badWrapHex), d.ap)
	if s.replay != 2 || s.tx != 31 || s.gid != 1 {
		t.Fatal("accepted invalid request")
	}
	send(g1, d.ap)
	if s.replay != 3 || s.tx != 32 || s.gid != 2 || !bytes.Equal(s.gtk, series(48)[32:]) || s.rx[1][16] != 7 || s.rx[0][16] != ap.tx {
		t.Fatal("GTK or pairwise state")
	}
	buf, err := os.ReadFile(d.dataout.Name())
	if err != nil || len(buf) < 80 {
		t.Fatal("missing G2")
	}
	out := ap.open(buf[32:], 24)
	if len(out) < 8 || be.Uint16(out[6:]) != 0x888e || !bytes.Equal(out[8:], unhex(g2Hex)) {
		t.Fatal("invalid encrypted G2")
	}
	s.rx[1][0] = 42
	send(g1, d.ap)
	if s.tx != 32 {
		t.Fatal("replayed G1 answered")
	}
	send(unhex(g1RetryHex), d.ap)
	if s.tx != 33 || s.rx[1][0] != 42 || s.replay != 4 {
		t.Fatal("GTK reinstalled")
	}
}

// RFC 3394 wrapping for the simulated AP, using the newly derived KEK.
func wrapForTest(k, v []byte) []byte {
	a, _ := aes.NewCipher(k)
	b := append(bytes.Repeat([]byte{0xa6}, 8), v...)
	var block [16]byte
	n := len(v) / 8
	for j := 0; j < 6; j++ {
		for i := 1; i <= n; i++ {
			copy(block[:8], b[:8])
			copy(block[8:], b[8*i:])
			a.Encrypt(block[:], block[:])
			be.PutUint64(b, be.Uint64(block[:])^uint64(j*n+i))
			copy(b[8*i:], block[8:])
		}
	}
	return b
}

func TestPairwiseRekey(t *testing.T) {
	d := testStation(t)
	s := d.sec
	old := bytes.Clone(s.tk)
	s.rx[1][4] = 100
	m1 := make([]byte, 99)
	copy(m1, unhex("0203005f02008a0010"))
	m1[16] = 3
	copy(m1[17:49], series(64)[32:])
	d.rekey(m1)
	if s.pending == nil || !bytes.Equal(old, s.tk) || s.tx != 32 {
		t.Fatal("M1 transition")
	}
	b, _ := os.ReadFile(d.dataout.Name())
	ap := session{tk: old}
	msg := ap.open(b[32:], 24)
	if len(msg) < 107 {
		t.Fatal("M2 not protected with previous PTK")
	}
	m2 := msg[8:]
	key := ptk(series(32), d.ap, d.self, m1[17:49], m2[17:49])
	if !validMIC(key, m2) || be.Uint16(m2[5:]) != 0x010a {
		t.Fatal("bad M2")
	}
	kde := append(bytes.Clone(stationRSN), unhex("dd16000fac010100")...)
	kde = append(kde, s.gtk...)
	kde = append(kde, 221, 0)
	w := wrapForTest(key[16:32], kde)
	m3 := eapReply(key, m1, 0x13ca, m1[17:49], w)
	m3[8], m3[16] = 16, 4
	clear(m3[81:97])
	copy(m3[81:97], digest(key[:16], m3)[:16])
	m3[81] ^= 1
	d.rekey(m3)
	if !bytes.Equal(old, s.tk) || s.tx != 32 || s.pending == nil {
		t.Fatal("accepted bad MIC")
	}
	m3[81] ^= 1
	d.rekey(m3)
	if s.pending != nil || !bytes.Equal(s.tk, key[32:48]) || s.tx != 0 || s.rx[1][4] != 100 || s.replay != 4 {
		t.Fatal("PTK refresh")
	}
	all, _ := os.ReadFile(d.dataout.Name())
	msg = ap.open(all[len(b)+32:], 24)
	if len(msg) != 107 || !validMIC(key, msg[8:]) || be.Uint16(msg[13:]) != 0x030a {
		t.Fatal("M4")
	}
	s.tx = 17
	d.rekey(m3)
	if s.tx != 17 {
		t.Fatal("PTK reinstallation")
	}
}
