// Adapted from OpenBSD rtwn.c and if_urtwn.c for single-chain 8188EU.
// See LICENSE. No EEPROM or OTP programming operations.
package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"time"
)

//go:embed rtl8188eufw.bin
var microcode []byte

func firmware(b []byte) []byte {
	if fmt.Sprintf("%x", sha256.Sum256(b)) != "1241ddbfc87f0495e0bf09d8b94c94680b60a3d8eeab89462b3c4d8d3e8a1ee0" || le.Uint16(b)&0xfff0 != 0x88e0 || int(le.Uint16(b[12:])) != len(b)-32 {
		fail("wrong firmware")
	}
	return b[32:]
}
func unpack(next func() byte) []byte {
	rom := bytes.Repeat([]byte{255}, 512)
	for {
		h := next()
		if h == 255 {
			return rom
		}
		off := int(h >> 4)
		if h&31 == 15 {
			lo := int(h >> 5)
			h = next()
			if h&15 == 15 {
				continue
			}
			off = lo | int(h&240)>>1
		}
		if off >= 64 {
			fail("bad eFuse section %d", off)
		}
		for j := 0; j < 4; j++ {
			if h&(1<<j) == 0 {
				a := off*8 + 2*j
				rom[a] = next()
				rom[a+1] = next()
			}
		}
	}
}
func (d *radio) romRead() {
	d.stage = "eFuse read"
	d.wr(0xcf, 1, 0x69)
	defer d.wr(0xcf, 1, 0)
	d.mod(0, 2, 0, 0x8000)
	d.mod(2, 2, 0, 0x1000)
	d.mod(8, 2, 0, 0x22)
	var pos uint32
	d.rom = unpack(func() byte {
		if pos >= 256 {
			fail("bad eFuse length")
		}
		// Bit 31 must be clear when issuing a READ. Do not set programming voltage.
		d.mod(0x30, 4, 0x8003ff00, pos<<8)
		pos++
		return byte(d.poll(0x30, 1<<31, 1<<31))
	})
	copy(d.self[:], d.rom[0xd7:0xdd])
	if d.self[0]&1 != 0 || d.self == (mac{}) {
		fail("bad factory MAC, check eFuse")
	}
	fmt.Printf("MAC %s\n", d.self)
}
func (d *radio) power() {
	d.stage = "power"
	d.mod(4, 2, 0x1800, 0) // leave WLAN suspend before polling power ready
	d.poll(4, 0x20000, 0x20000)
	d.mod(2, 1, 3, 0)
	d.mod(0x26, 1, 0, 128)
	d.mod(4, 2, 0x8000, 0)
	d.mod(4, 2, 0x1800, 0)
	d.mod(4, 2, 0, 0x100)
	d.poll(4, 0x100, 0)
	d.mod(0x23, 1, 16, 0)
	d.wr(0x100, 2, 0)
	d.wr(0x100, 2, 0x63f)
}
func (d *radio) dma() {
	d.stage = "DMA/LLT"
	for page := uint32(0); page <= 176; page++ {
		next := page + 1
		if page == 168 {
			next = 255
		}
		if page == 176 {
			next = 169
		}
		d.wr(0x1e0, 4, 1<<30|page<<8|next)
		d.poll(0x1e0, 3<<30, 0)
	}
	var low uint32
	if len(d.tx) == 3 {
		low = 9
	}
	d.wr(0x214, 1, 0)
	d.wr(0x200, 4, 1<<31|(168-low)<<16|low<<8)
	for _, a := range []uint16{0x424, 0x425, 0x45d, 0x114, 0x209} {
		d.wr(a, 1, 169)
	}
	d.mod(0x10c, 2, 0xfff4, []uint32{0, 0xfff0, 0xfaf0, 0xf5b0}[len(d.tx)])
	// 8188E: set the RX FIFO boundary before enabling either MAC.
	d.wr(0x116, 2, rxBoundary)
	d.wr(0x104, 1, 0x11)

	d.wr(0xb4, 4, 0xffffffff)
	d.wr(0xb0, 4, 0x24000300)
	d.wr(0xb8, 4, 0xf00)

	d.wr(0x42a, 2, 0x3030)
	d.wr(0x540, 2, 0x6404)
	d.wr(0x510, 2, 0x660f)
}
func (d *radio) resetMCU() {
	d.mod(0x1c, 1, 2, 0)
	d.mod(0x1c, 2, 0x800, 0)
	d.mod(2, 2, 0x400, 0)
	d.mod(0x1c, 1, 2, 0)
	d.mod(0x1c, 2, 0, 0x800)
	d.mod(2, 2, 0, 0x400)
}
func (d *radio) upload(b []byte) {
	d.stage = "firmware upload"
	if d.rd(0x80, 1)&128 != 0 {
		d.wr(0x80, 1, 0)
		d.resetMCU()
	}
	d.mod(0x80, 1, 0, 1)
	d.mod(0x80, 4, 1<<19, 0)
	d.mod(0x80, 1, 0, 4)
	for i := uint32(0); len(b) > 0; i++ {
		d.mod(0x80, 4, 7<<16, i<<16)
		page := b[:min(4096, len(b))]
		b = b[len(page):]
		for j := 0; j < len(page); {
			n := 196
			if len(page)-j < 196 {
				n = min(4, len(page)-j)
			}
			d.setup(0x40, 5, uint16(0x1000+j), page[j:j+n])
			j += n
		}
	}
	d.stage = "firmware checksum"
	d.poll(0x80, 4, 4)
	d.mod(0x80, 1, 1, 0)
	d.wr(0x81, 1, 0)
	d.mod(0x80, 4, 64, 2)
	d.resetMCU()
	d.stage = "firmware ready"
	d.poll(0x80, 64, 64)
	fmt.Println("firmware ready")
}
func (d *radio) rf(a uint16, v uint32) { d.wr(0x840, 4, uint32(a)<<20|v&0xfffff) }

// RTL8188EU path A. The 88E needs only the falling and rising edges
// (rtwn_rf_read). PI mode returns the result in HSPI, not LSSI.
func (d *radio) readRF(reg byte) uint32 {
	v := d.rd(0x824, 4)
	d.wr(0x824, 4, v&^(1<<31))
	time.Sleep(time.Millisecond)
	d.wr(0x824, 4, (v&^0x7f800000)|uint32(reg)<<23|1<<31)
	time.Sleep(time.Millisecond)
	addr := uint16(0x8a0)
	if d.rd(0x820, 4)&256 != 0 {
		addr = 0x8b8
	}
	return d.rd(addr, 4) & 0xfffff
}

const (
	rxBoundary = 0x23ff // urtwn: 9 KiB, inclusive
	macTxRx    = 0xc0
	rf20       = 0xc00
	// Management, HTC, PHY status, ICV/MIC, local/multicast/broadcast.
	// Keep APPFCS off. CCMP is handled in software (SECCFG=0).
	rcrBase = 0x7000600e
	rcrScan = rcrBase | 1    // any address, no BSSID matching
	rcrSTA  = rcrBase | 0xc0 // check BSSID for data and beacons
)

func (d *radio) filters(rcr uint32) {
	d.wr(0x608, 4, rcr)
	d.wr(0x620, 4, 0xffffffff)
	d.wr(0x624, 4, 0xffffffff)
	d.wr(0x6a0, 2, 0xffff) // management
	d.wr(0x6a2, 2, 0)      // control
	d.wr(0x6a4, 2, 0xffff) // data
}

func (d *radio) enableRX() {
	d.stage = "RX setup"
	d.wr(0x522, 1, 0xff)  // no TX queues while scanning
	d.mod(0x102, 1, 3, 0) // no link
	d.wr(0x680, 2, 0)
	d.wr(0x423, 1, 255)
	// Apply after firmware and macTable (which writes the low RCR bytes).
	// Match rtl8188eu_init_aggregation: neither USB nor DMA aggregation.
	d.mod(0xfe55, 1, 8, 16)
	d.mod(0x10c, 1, 4, 0)
	if d.rd(0x286, 1)&4 != 0 { // RXPKT_NUM.RW_RELEASE_EN drains the FIFO
		d.mod(0x286, 1, 4, 0)
	}
	d.wr(0x60f, 1, 4)
	d.filters(rcrScan)
	if v := d.rd(0x116, 2); v != rxBoundary {
		fail("RX FIFO boundary=%04x want=%04x", v, rxBoundary)
	}
	d.mod(0x100, 2, 0, macTxRx)
	d.wr(0x1f, 1, 7)
	d.mod(0xc04, 4, 0xff, 0x11) // path A, 1T1R
	d.mod(0x800, 4, 1, 1<<24)   // CCK, 20 MHz
	d.mod(0x800, 4, 0, 1<<25)   // OFDM
	d.mod(0x900, 4, 1, 0)
	d.mod(0x603, 1, 3, 4)
	d.mod(0xc50, 4, 0x7f, 0x20) // scan gain
	d.dumpRX("scan")
	if v := d.rd(0x100, 2); v&0xff != 0xff {
		fail("CR=%04x: DMA or MAC disabled", v)
	}
	// Do not abort just because a chip ignores an optional append bit.
	const required = 1<<31 | 1<<13 | 1<<7 | 1<<6 | 1<<3
	if v := d.rd(0x608, 4); v&required != rcrScan&required {
		fail("RCR=%08x want=%08x", v, rcrScan)
	}
}

func (d *radio) start() {
	b := firmware(microcode)
	d.romRead()
	d.power()
	d.dma()
	d.upload(b)
	d.stage = "MAC/BB"
	for _, s := range macTable {
		d.wr(s.addr, 1, s.value)
	}
	d.mod(2, 2, 0, 0x2003)
	d.wr(31, 1, 7)
	d.wr(2, 1, 0x17)
	for _, t := range [][]setting{bbTable, agcTable} {
		for _, s := range t {
			d.wr(s.addr, 4, s.value)
		}
	}
	d.wr(0xc50, 4, 0x69553422)
	d.wr(0xc50, 4, 0x69553420)
	xt := uint32(d.rom[0xb9])
	if xt == 255 {
		xt = 32
	}
	xt &= 63
	d.mod(0x24, 4, 0x7ff800, (xt|xt<<6)<<11)
	d.stage = "RF"
	saved := d.rd(0x870, 4) & 16
	d.mod(0x860, 4, 0, 1<<20)
	time.Sleep(50 * time.Microsecond)
	d.mod(0x860, 4, 0, 16)
	time.Sleep(50 * time.Microsecond)
	d.mod(0x824, 4, 0x400, 0)
	time.Sleep(50 * time.Microsecond)
	d.mod(0x824, 4, 0x800, 0)
	time.Sleep(50 * time.Microsecond)
	for _, s := range rfTable {
		if s.addr == 254 {
			time.Sleep(50 * time.Millisecond)
		} else {
			d.rf(s.addr, s.value)
		}
	}
	d.mod(0x870, 4, 16, saved)
	d.setup(0x40, 5, 0x610, d.self[:4])
	d.setup(0x40, 5, 0x614, d.self[4:])
	d.enableRX()
	d.stage = "RF channel readback"
	d.cckHighPower = d.rd(0x824, 4)&0x200 != 0
	channel := d.readRF(0x18)
	if d.debug {
		d.log("RF AC=%05x CHNLBW=%05x XTAL=%02x", d.readRF(0), channel, xt)
	}
	if channel&0x3ff != 7 {
		fail("unexpected RF channel register %#x", channel)
	}
	d.channelBase = channel &^ 0x8fff
	d.rf(0x18, channel|0x8000)
	time.Sleep(120 * time.Millisecond)
	if d.debug {
		d.log("RF after LC CHNLBW=%05x", d.readRF(0x18))
	}
}
func (d *radio) tune(ch int) {
	if ch < 1 || ch > 13 {
		fail("bad channel")
	}
	want := d.channelBase | rf20 | uint32(ch)
	var got uint32
	for attempt := 0; attempt < 2; attempt++ {
		d.rf(0x18, want)
		time.Sleep(15 * time.Millisecond)
		got = d.readRF(0x18)
		d.log("ch=%d RF18=%05x want=%05x", ch, got, want)
		if got&0x8fff == want&0x8fff {
			return
		}
	}
	fail("RF tune ch=%d CHNLBW=%05x want=%05x", ch, got, want)
}
func (d *radio) station(ch int) {
	if ch < 1 || ch > 11 {
		fail("TX limited to ch 1-11")
	}
	group := ch / 3
	p := uint32(d.rom[16+group])
	if p == 0 || p > 63 {
		fail("missing factory CCK calibration")
	}
	p = min(p, 24)
	d.mod(0xe08, 4, 0xff00, p<<8)
	d.mod(0x86c, 4, 0xffffff00, p<<24|p<<16|(max(p, 9)-9)<<8)
	d.setup(0x40, 5, 0x618, d.ap[:4])
	d.setup(0x40, 5, 0x61c, d.ap[4:])
	d.mod(0x102, 1, 3, 2)
	d.filters(rcrSTA)
	d.mod(0x100, 2, 0, macTxRx)
	d.wr(0x522, 1, 0)
	d.dumpRX("station")
}
