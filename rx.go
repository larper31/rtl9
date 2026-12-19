package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func (d *radio) log(format string, args ...any) {
	if d.debug {
		out := d.trace
		if out == nil {
			out = os.Stderr
		}
		fmt.Fprintf(out, "rx "+format+"\n", args...)
	}
}

func (d *radio) dumpRX(where string) {
	if !d.debug {
		return
	}
	d.log("%s CR=%04x MSR=%02x TXPAUSE=%02x RF_CTRL=%02x SYS_FUNC=%04x BB=%08x/%08x TRXPATH=%08x AGC=%02x BW=%02x",
		where, d.rd(0x100, 2), d.rd(0x102, 1), d.rd(0x522, 1), d.rd(31, 1), d.rd(2, 2), d.rd(0x800, 4), d.rd(0x900, 4), d.rd(0xc04, 4), d.rd(0xc50, 1), d.rd(0x603, 1))
	d.log("RCR=%08x RXFLTMAP=%04x/%04x/%04x MAR=%08x%08x SECCFG=%04x",
		d.rd(0x608, 4), d.rd(0x6a0, 2), d.rd(0x6a2, 2), d.rd(0x6a4, 2), d.rd(0x624, 4), d.rd(0x620, 4), d.rd(0x680, 2))
	d.log("TRXDMA=%04x TRXFF_BNDY=%08x PBP=%02x USB_SPECIAL=%02x RX_DRVINFO_SZ=%02x RX_PKT_LIMIT=%02x",
		d.rd(0x10c, 2), d.rd(0x114, 4), d.rd(0x104, 1), d.rd(0xfe55, 1), d.rd(0x60f, 1), d.rd(0x60c, 1))
	d.dumpDMA()
}

// RTL8188E RXERR_RPT multiplexes free-running 20-bit counters.
// Change only the selector and keep bit 27 (reset) clear.
func (d *radio) rxCounters() [5]uint32 {
	var values [5]uint32
	old := d.rd(0x667, 1) & 0xf0
	for i, sel := range [...]uint32{6, 7, 2, 3, 15} {
		d.wr(0x667, 1, sel<<4)
		values[i] = d.rd(0x664, 4) & 0xfffff
	}
	d.wr(0x667, 1, old)
	return values
}

func (d *radio) dumpDMA() {
	d.log("RXFF_PTR=%08x RXPKT_NUM=%08x RXDMA_STATUS=%08x HISR=%08x HISRE=%08x",
		d.rd(0x11c, 4), d.rd(0x284, 4), d.rd(0x288, 4), d.rd(0xb4, 4), d.rd(0xbc, 4))
}

const rxSize = 16384

type transfer struct {
	buf []byte
	at  time.Time
	err error
}

// 9front clamps positive USB timeouts to at least Xfertmout (2000 ms).
// Keep one read outstanding across channel changes. Only the main goroutine
// processes frames, sends replies and touches EP0. Never join separate reads.
func (d *radio) startReader(in io.Reader) func() {
	d.ready = make(chan transfer, 8)
	d.free = make(chan []byte, cap(d.ready)+2)
	for i := 0; i < cap(d.free); i++ {
		d.free <- make([]byte, rxSize)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			buf := <-d.free
			n, err := in.Read(buf)
			t := transfer{buf[:n], time.Now(), err}
			select {
			case d.ready <- t:
			case <-stop:
				return
			}
			if err != nil && err != io.EOF && !timedOut(err) {
				return
			}
			if n == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	return func() { close(stop); <-done }
}

func timedOut(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "timeout") || strings.Contains(s, "timed out")
}

type rxStats struct {
	reads, bytes, timeouts, empty, stale, waits        int
	desc, reports, invalid, truncated, crc, icv, short int
	mgmt, data, other, beacons, rejected, offChannel   int
}

func (s rxStats) String() string {
	return fmt.Sprintf("reads=%d bytes=%d timeout=%d empty=%d stale=%d waits=%d desc=%d report=%d invalid=%d trunc=%d crc=%d icv=%d short=%d mgmt=%d data=%d other=%d beacon=%d rejected=%d offchan=%d",
		s.reads, s.bytes, s.timeouts, s.empty, s.stale, s.waits, s.desc, s.reports, s.invalid, s.truncated, s.crc, s.icv, s.short,
		s.mgmt, s.data, s.other, s.beacons, s.rejected, s.offChannel)
}

func (d *radio) receive(fn func([]byte)) {
	select {
	case t := <-d.ready:
		d.consume(t, fn)
	case <-time.After(25 * time.Millisecond):
		d.stats.waits++
	}
}

func (d *radio) consume(t transfer, fn func([]byte)) {
	defer func() { d.free <- t.buf[:cap(t.buf)] }()
	d.stats.reads++
	if len(t.buf) > 0 {
		d.zeros = 0
		d.stats.bytes += len(t.buf)
		if t.at.Before(d.since) {
			d.stats.stale++
		} else {
			d.frames(t.buf, fn)
		}
	}
	switch {
	case t.err != nil && timedOut(t.err):
		d.stats.timeouts++
	case t.err != nil && t.err != io.EOF:
		fail("bulk IN ep%d: %v (%s)", d.rx.num, t.err, d.stats)
	case len(t.buf) == 0:
		// EHCI may signal a stall as a zero-length read. A single
		// zero-length packet can also terminate a USB transfer.
		d.stats.empty++
		d.zeros++
		if d.zeros >= 8 {
			fail("bulk IN ep%d repeated empty reads, possible stall (%s)", d.rx.num, d.stats)
		}
	}
}

// 88E USB RX, 6 little-endian DWORDs. Only use the initial count as
// an upper bound. With aggregation off we have observed 0x60 and 0x70
// there even when a single frame consumes the entire USB transfer.
func (d *radio) frames(b []byte, fn func([]byte)) {
	s := &d.stats
	if len(b) < 24 {
		s.truncated++
		if s.truncated <= 2 {
			d.log("short USB transfer len=%d", len(b))
		}
		return
	}
	rawCount := int(b[10])
	count := max(1, rawCount)
	for i := 0; i < count; i++ {
		w := le.Uint32(b)
		n := int(w & 0x3fff)
		info, shift := 8*int(w>>16&15), int(w>>24&3)
		off := 24 + info + shift
		report := b[13] >> 6
		s.desc++
		if d.debug && (s.desc <= 3 || report == 0 && (n == 0 || off+n > len(b)) && s.invalid+s.truncated < 2) {
			d.log("usb=%d pkt=%d rawCount=%d dw=%08x/%08x/%08x/%08x/%08x/%08x len=%d info=%d shift=%d report=%d",
				len(b), i+1, rawCount, w, le.Uint32(b[4:]), le.Uint32(b[8:]), le.Uint32(b[12:]), le.Uint32(b[16:]), le.Uint32(b[20:]), n, info, shift, report)
		}
		if report != 0 {
			s.reports++
		}
		if n == 0 {
			if report == 0 {
				s.invalid++
			}
			return
		}
		if off+n > len(b) {
			s.truncated++
			return
		}
		if report == 0 {
			f := b[off : off+n : off+n]
			if w&0x4000 != 0 {
				s.crc++
			}
			if w&0x8000 != 0 {
				s.icv++
			}
			switch {
			case w&0xc000 != 0: // never pass failed CRC/ICV
			case n < 24:
				s.short++
			case n > 4096 || f[0]&3 != 0:
				s.invalid++
			default:
				if s.desc <= 3 {
					d.log("fc=%04x rate=%02x phy=%t", le.Uint16(f), b[12]&0x7f, w&(1<<26) != 0)
				}
				switch f[0] & 12 {
				case 0:
					s.mgmt++
					if f[0] == 0x80 {
						s.beacons++
						d.beaconDBM = 0
						if w&(1<<26) != 0 {
							d.beaconDBM = beaconPower(b[12]&0x3f, b[24:24+info], d.cckHighPower)
						}
					}
				case 8:
					s.data++
				default:
					s.other++
				}
				fn(f)
			}
		}
		if i+1 < count {
			next := (off + n + 127) &^ 127
			if next >= len(b) {
				return // no further descriptor, even if rawCount suggests one
			}
			if next+24 > len(b) {
				s.truncated++
				return
			}
			b = b[next:]
		}
	}
}
