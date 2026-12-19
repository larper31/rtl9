package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLeaseDNS(t *testing.T) {
	l := lease{addr: 0xc0000266, mask: 0xffffff00, gw: 0xc0000201, dns: 0xcb007135}
	s := dnsState{path: filepath.Join(t.TempDir(), "ndb")}
	writeDB := func(data string) {
		t.Helper()
		if err := os.WriteFile(s.path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	assertDB := func(want string) {
		t.Helper()
		data, err := os.ReadFile(s.path)
		if err != nil || string(data) != want {
			t.Fatalf("database %q error %v, want %q", data, err, want)
		}
	}
	if _, err := s.update(l); err == nil {
		t.Fatal("created missing device")
	}
	writeDB("")
	if _, err := s.update(lease{}); err != nil {
		t.Fatal(err)
	}
	assertDB("")
	const original = "ip=192.0.2.102 ipmask=255.255.255.0 ipgw=192.0.2.1\n\tdns=203.0.113.53\n"
	for i := 0; i < 2; i++ {
		if msg, err := s.update(l); err != nil || !strings.Contains(msg, "verified") {
			t.Fatal(msg, err)
		}
		assertDB(original)
	}
	l.dns = 0x01010101
	if _, err := s.update(l); err != nil {
		t.Fatal(err)
	}
	assertDB(strings.Replace(original, "203.0.113.53", "1.1.1.1", 1))
	s.close()
	assertDB("")
	const external = "ip=10.0.0.2\n\tdns=10.0.0.1\n"
	writeDB(external)
	if msg, err := s.update(l); err != nil || !strings.Contains(msg, "unchanged") {
		t.Fatal(msg, err)
	}
	s.close()
	assertDB(external)
	writeDB("")
	if _, err := s.update(l); err != nil {
		t.Fatal(err)
	}
	writeDB(external)
	s.close()
	assertDB(external)
}
