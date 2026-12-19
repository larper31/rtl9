package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const iproute = "/net/iproute"

// Keep this separate from DHCP. A boot service can change routes after ACK.
type routeGuard struct {
	gw       ip
	idx      int
	read     func() ([]byte, error)
	write    func(string) error
	next     time.Time
	previous string
	added    bool
	active   bool
}

func newRouteGuard(gw ip, idx int) *routeGuard {
	return &routeGuard{gw: gw, idx: idx, read: readRoutes, write: writeRoute}
}

// A virtual iproute has no stat size. Give each read room for complete rows.
func readRoutes() ([]byte, error) {
	f, err := os.Open(iproute)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf [8192]byte
	var data []byte
	for {
		n, e := f.Read(buf[:])
		data = append(data, buf[:n]...)
		if e == io.EOF {
			return data, nil
		}
		if e != nil {
			return nil, e
		}
		if n == 0 || len(data) > 1<<20 {
			return nil, fmt.Errorf("incomplete iproute read")
		}
	}

}

func writeRoute(cmd string) error {
	f, err := os.OpenFile(iproute, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	// Set the tag on this open channel, keeping the add command identical
	// to the short form accepted by the terminal. Tagging is optional.
	if strings.HasPrefix(cmd, "add ") || strings.HasPrefix(cmd, "remove ") {
		if _, e := f.Write([]byte("tag rtl9")); e != nil {
			fmt.Fprintln(os.Stderr, "iproute tag unavailable:", e)
		}
	}
	n, err := f.Write([]byte(cmd))
	if err == nil && n != len(cmd) {
		return io.ErrShortWrite
	}
	return err
}

type routeState int

const (
	absent routeState = iota
	own
	sameGateway
	other
)

func defaultMask(m string) bool { return m == "/96" || m == "/0" || m == "0.0.0.0" }

func (r *routeGuard) state() (routeState, error) {
	data, err := r.read()
	if err != nil {
		return absent, err
	}
	// 9front shows IPv4 /0 as /96 and /24 as /120, in IPv6-sized masks.
	// Columns: destination mask gateway type [tag] interface source mask.
	found := absent
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "0.0.0.0" {
			continue
		}
		if len(f) < 7 {
			return absent, fmt.Errorf("short iproute row")
		}
		if !defaultMask(f[1]) {
			continue
		}
		if len(f) > 8 || f[2] != r.gw.String() ||
			(f[len(f)-3] != "-" && f[len(f)-3] != strconv.Itoa(r.idx)) ||
			f[len(f)-2] != "0.0.0.0" || !defaultMask(f[len(f)-1]) {
			return other, nil
		}
		if len(f) == 8 && f[4] == "rtl9" {
			if found == absent {
				found = own
			}
		} else {
			found = sameGateway
		}
	}
	return found, nil
}

func (r *routeGuard) path() string {
	return fmt.Sprintf("0.0.0.0 0.0.0.0 %s", r.gw)
}

// The route command carries a four-character tag, so a pre-existing
// route via the same gateway won't be taken down on disconnect.
func (r *routeGuard) ensure() (string, bool) {
	state, err := r.state()
	r.active = err == nil && (state == own || state == sameGateway)
	if err != nil {
		return "read failed: " + err.Error(), false
	}
	if state == other {
		return "existing IPv4 default left unchanged", false
	}
	if state == sameGateway {
		return "matching gateway left unchanged", false
	}
	if state == own {
		return "verified", false
	}
	if err := r.write("add " + r.path()); err != nil {
		return "add failed: " + err.Error(), false
	}
	r.added = true
	state, err = r.state()
	r.active = err == nil && (state == own || state == sameGateway)
	if err != nil {
		return "readback failed: " + err.Error(), false
	}
	if state == sameGateway {
		return "verified untagged", true
	}
	if state == own {
		return "verified", true
	}
	if state == other {
		return "another IPv4 default found on readback", false
	}
	return "missing after add", false
}

func (r *routeGuard) poll(now time.Time) bool {
	if r == nil || now.Before(r.next) {
		return false
	}
	r.next = now.Add(5 * time.Second)
	msg, installed := r.ensure()
	if installed || msg != r.previous {
		fmt.Printf("IPv4 route via %s ipifc %d: %s (added=%t)\n", r.gw, r.idx, msg, installed)
	}
	r.previous = msg
	return installed
}

func (r *routeGuard) close() {
	if !r.added {
		return
	}
	if state, err := r.state(); err == nil && state == own {
		if err := r.write("remove " + r.path()); err != nil {
			if err := r.write("del " + r.path()); err != nil {
				fmt.Fprintln(os.Stderr, "route cleanup:", err)
			}
		}
	}
}
