package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Fixed synthetic four-way exchange. Expected replies independently
// calculated using Python hmac and cryptography AES key wrapping.
func TestFourWay(t *testing.T) {
	m1 := unhex("0203005f02008a00100000000000000001404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
	m2 := unhex("0203007502010a00000000000000000001202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0000000000000000000000000000000000000000000000000000000000000000d1aed0089fcae62d16f25aaeb22af870001630140100000fac040100000fac040100000fac020000")
	m3 := unhex("020300970213ca00100000000000000002404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f000000000000000000000000000000000000000000000000000000000000000036dff967c18561273e866d37e2f406a60038e3bc4acd18748b73c71272bdd020cf057774a67c248c1d22552f19d9f50305586650e687bec42c62d20caf7ea7a063f742b250031806ccce")
	m4 := unhex("0203005f02030a000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000051411a76976bab87ecf388edd15c9b600000")
	tk := unhex("749d5c585941f7aab09adb382a9bdcab")
	d := radio{self: mac{2, 1, 2, 3, 4, 5}, ap: mac{2, 1, 2, 3, 4, 6}, tx: []endpoint{{2, 512}}}
	dir := t.TempDir()
	var e error
	d.in, e = os.Create(filepath.Join(dir, "in"))
	if e != nil {
		t.Fatal(e)
	}
	defer d.in.Close()
	d.dataout, e = os.Create(filepath.Join(dir, "out"))
	if e != nil {
		t.Fatal(e)
	}
	defer d.dataout.Close()
	bad := bytes.Clone(m3)
	bad[85] ^= 1
	for _, p := range [][]byte{m1, bad, m3} {
		f := make([]byte, 24)
		f[0] = 8
		f[1] = 2
		copy(f[4:], d.self[:])
		copy(f[10:], d.ap[:])
		copy(f[16:], d.ap[:])
		f = append(f, 0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e)
		f = append(f, p...)
		buf := make([]byte, 16384)
		le.PutUint16(buf, uint16(len(f)))
		copy(buf[24:], f)
		write(d.in, buf)
	}
	if _, e = d.in.Seek(0, 0); e != nil {
		t.Fatal(e)
	}
	stop := d.startReader(d.in)
	defer stop()
	d.negotiate(network{rsn: stationRSN[2:]}, series(32), series(64)[32:])
	if !bytes.Equal(d.sec.tk, tk) || !bytes.Equal(d.sec.gtk, series(16)) {
		t.Fatal("keys")
	}
	b, e := os.ReadFile(d.dataout.Name())
	if e != nil {
		t.Fatal(e)
	}
	for _, expected := range [][]byte{m2, m4} {
		if len(b) < 64 {
			t.Fatal("short TX")
		}
		n := int(le.Uint16(b)) + 32
		if n > len(b) || !bytes.Equal(b[64:n], expected) {
			t.Fatal("incorrect reply")
		}
		b = b[n:]
	}
	if len(b) > 0 {
		t.Fatal("extra replies")
	}
}
