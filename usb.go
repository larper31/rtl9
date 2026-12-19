// Device access through 9front usb(3). All setup transactions use a single
// descriptor. The device identity is checked again after opening it.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

var le = binary.LittleEndian
var be = binary.BigEndian

type fault struct{ error }

func fail(f string, a ...any) { panic(fault{fmt.Errorf(f, a...)}) }
func check(e error) {
	if e != nil {
		fail("%v", e)
	}
}
func write(w io.Writer, b []byte) {
	n, e := w.Write(b)
	check(e)
	if n != len(b) {
		fail("short write %d/%d", n, len(b))
	}
}
func command(path, s string) {
	f, e := os.OpenFile(path, os.O_WRONLY, 0)
	check(e)
	defer f.Close()
	write(f, []byte(s))
}
func info(path string) string {
	f, e := os.Open(path)
	if e != nil {
		return ""
	}
	defer f.Close()
	var b [4096]byte
	n, _ := f.Read(b[:])
	return string(b[:n])
}
func matches(s string) bool {
	w := strings.Fields(strings.ToLower(s))
	var vid, pid uint64
	for i := 0; i+1 < len(w); i++ {
		switch w[i] {
		case "vid":
			vid, _ = strconv.ParseUint(strings.TrimPrefix(w[i+1], "0x"), 16, 16)
		case "did", "pid":
			pid, _ = strconv.ParseUint(strings.TrimPrefix(w[i+1], "0x"), 16, 16)
		}
	}
	return vid == 0xbda && pid == 0x8179
}
func locate(id string) string {
	if id != "" {
		n, e := strconv.Atoi(id)
		if e != nil || n < 1 || n > 65535 {
			fail("invalid USB number")
		}
		return fmt.Sprintf("/dev/usb/ep%d", n)
	}
	list, e := os.ReadDir("/dev/usb")
	check(e)
	root := ""
	for _, f := range list {
		n := f.Name()
		if !strings.HasPrefix(n, "ep") || !strings.HasSuffix(n, ".0") {
			continue
		}
		p := "/dev/usb/" + n
		if matches(info(p + "/ctl")) {
			if root != "" {
				fail("several adapters, use -d NUMBER")
			}
			root = strings.TrimSuffix(p, ".0")
		}
	}
	if root == "" {
		fail("0bda:8179 not found; see /dev/usbevent and use -d NUMBER")
	}
	return root
}

type endpoint struct{ num, size int }
type radio struct {
	configuration    byte
	sec              *session
	channelBase      uint32
	cckHighPower     bool
	beaconDBM        int // current RX callback only
	root             string
	ctrl             io.ReadWriter
	rx               endpoint
	tx               []endpoint
	in, out, dataout *os.File
	rom              []byte
	self, ap         mac
	seq              uint16
	stage            string
	debug            bool
	trace            io.Writer
	stats            rxStats
	ready            chan transfer
	free             chan []byte
	since            time.Time
	zeros            int
}

func (d *radio) setup(kind, request byte, value uint16, data []byte) {
	d.request(kind, request, value, 0, data)
}
func (d *radio) request(kind, request byte, value, index uint16, data []byte) {
	h := make([]byte, 8, 8+len(data))
	h[0] = kind
	h[1] = request
	le.PutUint16(h[2:], value)
	le.PutUint16(h[4:], index)
	le.PutUint16(h[6:], uint16(len(data)))
	if kind&128 == 0 {
		h = append(h, data...)
	}
	write(d.ctrl, h)
	if kind&128 != 0 {
		n, e := d.ctrl.Read(data)
		check(e)
		if n != len(data) {
			fail("short USB reply at %#x: %d/%d", value, n, len(data))
		}
	}
}
func (d *radio) identify() {
	var b [18]byte
	d.setup(0x80, 6, 0x100, b[:])
	if b[0] != 18 || b[1] != 1 || le.Uint16(b[8:]) != 0xbda || le.Uint16(b[10:]) != 0x8179 {
		fail("wrong device %04x:%04x", le.Uint16(b[8:]), le.Uint16(b[10:]))
	}
	var c [9]byte
	d.setup(0x80, 6, 0x200, c[:])
	n := le.Uint16(c[2:])
	if c[0] != 9 || c[1] != 2 || n < 9 || n > 2048 {
		fail("invalid USB configuration")
	}
	cfg := make([]byte, n)
	d.setup(0x80, 6, 0x200, cfg)
	if [9]byte(cfg) != c || c[5] == 0 {
		fail("inconsistent USB configuration")
	}
	d.configuration = c[5]
	d.endpoints(cfg)
}
func (d *radio) endpoints(b []byte) {
	ok := false
	var seen [16]bool
	for len(b) > 0 {
		if len(b) < 2 || b[0] < 2 || int(b[0]) > len(b) {
			fail("truncated descriptor")
		}
		x := b[:b[0]]
		b = b[len(x):]
		if x[1] == 4 {
			ok = len(x) >= 9 && x[2] == 0 && x[3] == 0 && x[5] == 255
		}
		if !ok || x[1] != 5 || len(x) < 7 || x[3]&3 != 2 {
			continue
		}
		ep := endpoint{int(x[2] & 15), int(le.Uint16(x[4:]))}
		if ep.num == 0 || seen[ep.num] || (ep.size != 512 && ep.size != 64) {
			fail("unexpected bulk endpoint %v", ep)
		}
		seen[ep.num] = true
		if x[2]&128 != 0 {
			if d.rx.num != 0 {
				fail("ambiguous bulk IN")
			}
			d.rx = ep
		} else {
			d.tx = append(d.tx, ep)
		}
	}
	if d.rx.num == 0 || len(d.tx) < 1 || len(d.tx) > 3 {
		fail("missing RTL8188EU bulk pipes")
	}
}

// EP0 can answer vendor requests even when bulk endpoints are not
// configured. Never reselect an active configuration (resets toggles).
func (d *radio) configureUSB() {
	var active [1]byte
	d.setup(0x80, 8, 0, active[:])
	d.log("USB configuration=%d expected=%d", active[0], d.configuration)
	if active[0] == 0 {
		d.setup(0, 9, uint16(d.configuration), nil)
		d.setup(0x80, 8, 0, active[:])
		d.log("USB after SET_CONFIGURATION=%d", active[0])
	}
	if active[0] != d.configuration {
		fail("USB configuration %d, want %d", active[0], d.configuration)
	}
}

// USB GET_STATUS and CLEAR_FEATURE(ENDPOINT_HALT) take bEndpointAddress,
// including bit 7. A cleared stall also resets the host-side DATA toggle.
func (d *radio) checkIN() {
	addr := uint16(0x80 | d.rx.num)
	var status [2]byte
	d.request(0x82, 0, 0, addr, status[:])
	d.log("bulk IN addr=%02x status=%04x buffer=%d", addr, le.Uint16(status[:]), rxSize)
	if status[0]&1 != 0 {
		d.request(2, 1, 0, addr, nil)
		command(fmt.Sprintf("%s.%d/ctl", d.root, d.rx.num), "clrhalt")
		d.request(0x82, 0, 0, addr, status[:])
		if status[0]&1 != 0 {
			fail("bulk IN %02x still halted", addr)
		}
		d.log("cleared bulk IN halt")
	}
}

func (d *radio) bulk(ep endpoint, read bool) *os.File {
	mode, flags := "w", os.O_WRONLY
	if read {
		mode, flags = "r", os.O_RDONLY
	}
	base := fmt.Sprintf("%s.%d/", d.root, ep.num)
	if _, e := os.Stat(base + "ctl"); e != nil {
		command(d.root+".0/ctl", fmt.Sprintf("new %d bulk %s", ep.num, mode))
	}
	command(base+"ctl", fmt.Sprintf("maxpkt %d", ep.size))
	timeout := 2000 // minimum nonzero timeout in 9front usb.h
	command(base+"ctl", fmt.Sprintf("timeout %d", timeout))
	f, e := os.OpenFile(base+"data", flags, 0)
	check(e)
	if d.debug {
		d.log("%sdata timeout=%d ctl=%q", base, timeout, strings.TrimSpace(info(base+"ctl")))
	}
	return f
}
func (d *radio) rd(a uint16, n int) uint32 {
	var b [4]byte
	d.setup(0xc0, 5, a, b[:n])
	return le.Uint32(b[:])
}
func (d *radio) wr(a uint16, n int, v uint32) {
	var b [4]byte
	le.PutUint32(b[:], v)
	d.setup(0x40, 5, a, b[:n])
}
func (d *radio) mod(a uint16, n int, clr, set uint32) { v := d.rd(a, n); d.wr(a, n, (v&^clr)|set) }
func (d *radio) poll(a uint16, mask, val uint32) uint32 {
	until := time.Now().Add(1500 * time.Millisecond)
	for {
		v := d.rd(a, 4)
		if v&mask == val {
			return v
		}
		if time.Now().After(until) {
			fail("timeout reg=%#x value=%#x mask=%#x want=%#x", a, v, mask, val)
		}
		time.Sleep(time.Millisecond)
	}
}
