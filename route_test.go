package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const lanRows = "192.168.1.0 /120 192.168.1.0 4i ifc 1 0.0.0.0 /96\n192.168.1.2 /128 192.168.1.2 4u ifc 1 0.0.0.0 /96\nfe80:: /64 fe80:: 6i ifc 0 fe80::1 /128\n"
const tagged = "0.0.0.0 /96 192.168.1.1 4 rtl9 1 0.0.0.0 /96\n"

func TestRestoreDefault(t *testing.T) {
	table := lanRows
	var cmds []string
	r := newRouteGuard(0xc0a80101, 1)
	r.read = func() ([]byte, error) { return []byte(table), nil }
	r.write = func(s string) error {
		cmds = append(cmds, s)
		switch s {
		case "add 0.0.0.0 0.0.0.0 192.168.1.1":
			table = tagged + lanRows
		case "remove 0.0.0.0 0.0.0.0 192.168.1.1":
			table = lanRows
		default:
			t.Fatal(s)
		}
		return nil
	}
	for _, want := range []bool{true, false, true, false} {
		if msg, added := r.ensure(); msg != "verified" || added != want {
			t.Fatal(msg, added)
		}
		if !want {
			table = lanRows
		}
	}
	table = tagged + lanRows
	r.close()
	if len(cmds) != 3 || table != lanRows {
		t.Fatal(cmds)
	}
}

func TestPreserveOtherDefaults(t *testing.T) {
	r := newRouteGuard(0xc0a80101, 1)
	r.added = true
	r.write = func(s string) error { t.Fatal("modified route", s); return nil }
	for _, row := range []string{
		"0.0.0.0 /96 192.168.1.1 4 1 0.0.0.0 /96\n",
		"0.0.0.0 /96 10.0.0.1 4 dhcp 0 0.0.0.0 /96\n",
		strings.Replace(tagged, "rtl9 1", "rtl9 2", 1),
		strings.Replace(tagged, "rtl9", "ifc", 1),
	} {
		r.read = func() ([]byte, error) { return []byte(lanRows + row), nil }
		if msg, added := r.ensure(); added || !strings.Contains(msg, "unchanged") {
			t.Fatal(msg)
		}
		r.close()
	}
	r.read = func() ([]byte, error) { return nil, errors.New("offline") }
	if msg, _ := r.ensure(); !strings.Contains(msg, "read failed") {
		t.Fatal(msg)
	}
	r.close()
}

func TestRouteReadBack(t *testing.T) {
	r := newRouteGuard(0xc0a80101, 1)
	r.read = func() ([]byte, error) { return []byte(lanRows), nil }
	r.write = func(string) error { return nil }
	if msg, added := r.ensure(); msg != "missing after add" || added {
		t.Fatal(msg)
	}
	r.write = func(string) error { return errors.New("denied") }
	if msg, added := r.ensure(); msg != "add failed: denied" || added {
		t.Fatal(msg)
	}
}

func TestShortDefault(t *testing.T) {
	for _, tag := range []string{"", "rtl9 "} {
		table := lanRows
		r := newRouteGuard(0xc0a80101, 1)
		r.read = func() ([]byte, error) { return []byte(table), nil }
		writes := 0
		r.write = func(s string) error {
			writes++
			if s != "add 0.0.0.0 0.0.0.0 192.168.1.1" {
				t.Fatal(s)
			}
			table += "0.0.0.0 /96 192.168.1.1 4 " + tag + "- 0.0.0.0 /96\n"
			return nil
		}
		if msg, added := r.ensure(); !added || !strings.HasPrefix(msg, "verified") {
			t.Fatal(msg)
		}
		if _, added := r.ensure(); added || writes != 1 {
			t.Fatal("duplicate route")
		}
		if tag == "" {
			r.close()
		}
	}
}

func TestBootRouteGuard(t *testing.T) {
	const lan = "192.0.2.0 /120 192.0.2.0 4i ifc 1 0.0.0.0 /96\n"
	const defaultRow = "0.0.0.0 /96 192.0.2.1 4 rtl9 - 0.0.0.0 /96\n"
	table := lan
	r := newRouteGuard(0xc0000201, 1)
	reads := 0
	r.read = func() ([]byte, error) { reads++; return []byte(table), nil }
	r.write = func(s string) error {
		if s != "add 0.0.0.0 0.0.0.0 192.0.2.1" {
			t.Fatal(s)
		}
		table = defaultRow + lan
		return nil
	}
	now := time.Now()
	if !r.poll(now) || !r.active || reads != 2 {
		t.Fatal("initial default")
	}
	table = lan
	for i := 1; i < 20; i++ {
		if r.poll(now.Add(time.Duration(i)*250*time.Millisecond)) || reads != 2 {
			t.Fatal("premature check")
		}
	}
	if !r.poll(now.Add(5*time.Second)) || !r.active || reads != 4 {
		t.Fatal("missing route not restored")
	}
	table = "0.0.0.0 /96 10.1.2.3 4 dhcp 0 0.0.0.0 /96\n" + lan
	if r.poll(now.Add(10*time.Second)) || r.active || reads != 5 {
		t.Fatal("other interface")
	}
	table = "0.0.0.0 /96 192.0.2.1 4\n"
	if r.poll(now.Add(15*time.Second)) || r.active || reads != 6 {
		t.Fatal("incomplete table")
	}
}

func BenchmarkRouteState(b *testing.B) {
	r := newRouteGuard(0xc0a80101, 1)
	data := []byte(tagged + strings.Repeat(lanRows, 4))
	r.read = func() ([]byte, error) { return data, nil }
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if state, err := r.state(); err != nil || state != own {
			b.Fatal(state, err)
		}
	}
}
