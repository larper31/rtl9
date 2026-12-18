package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

func mustFail(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if _, ok := recover().(fault); !ok {
			t.Fatal("expected controlled failure")
		}
	}()
	fn()
}
func unhex(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func series(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

type fake struct {
	config, halt            byte
	selected, cleared       int
	boundarySet             bool
	rfRegs                  [256]uint32
	hw                      [16]uint32
	reg                     [65536]byte
	dev, cfg, read, fw, rom []byte
	writes                  int
}

func (m *fake) Read(b []byte) (int, error) { return copy(b, m.read), nil }
func (m *fake) Write(b []byte) (int, error) {
	a := int(le.Uint16(b[2:]))
	n := int(le.Uint16(b[6:]))
	if b[0] == 0x82 || b[0] == 2 {
		if le.Uint16(b[4:]) != 0x81 || a != 0 {
			panic("endpoint index")
		}
		switch {
		case b[0] == 0x82 && b[1] == 0 && n == 2:
			m.read = []byte{m.halt, 0}
		case b[0] == 2 && b[1] == 1 && n == 0:
			m.halt = 0
			m.cleared++
		default:
			panic("endpoint request")
		}
		return len(b), nil
	}
	if b[4] != 0 || b[5] != 0 {
		panic("index")
	}
	switch b[0] {
	case 0:
		if b[1] != 9 || n != 0 || a != 1 {
			panic("configuration")
		}
		m.selected++
		m.config = byte(a)
	case 128:
		if b[1] == 8 && n == 1 && a == 0 {
			m.read = []byte{m.config}
			break
		}
		if b[1] != 6 {
			panic("descriptor")
		}
		if a == 256 {
			m.read = m.dev
		} else {
			m.read = m.cfg
		}
	case 192:
		if b[1] != 5 {
			panic("request")
		}
		m.read = m.reg[a : a+n]
	case 64:
		if b[1] != 5 || len(b) != n+8 {
			panic("write")
		}
		m.writes++
		copy(m.reg[a:], b[8:])
		if a == 0x30 {
			if m.reg[51]&128 != 0 {
				panic("OTP write")
			}
			m.reg[48] = m.rom[m.reg[49]]
			m.reg[51] |= 128
		}
		if a == 4 {
			m.reg[5] &^= 1
		}
		if a == 0x116 {
			if m.reg[0x100]&0xc0 != 0 || le.Uint16(b[8:]) != 0x23ff {
				panic("late or wrong RX boundary")
			}
			m.boundarySet = true
		}
		if a == 0x100 && m.reg[a]&0xc0 != 0 && !m.boundarySet {
			panic("MAC before FIFO boundary")
		}
		if a == 0x840 {
			v := le.Uint32(b[8:])
			m.rfRegs[v>>20] = v & 0xfffff
			m.rfRegs[0x18] &^= 0x8000 // LC finished
		}
		if a == 0x824 && m.reg[0x827]&128 != 0 {
			v := m.rfRegs[byte(le.Uint32(b[8:])>>23)]
			addr := 0x8a0
			if m.reg[0x821]&1 != 0 {
				addr = 0x8b8
			}
			le.PutUint32(m.reg[addr:], v)
		}
		if a == 0x667 {
			if b[8]&8 != 0 {
				panic("reset hardware counters")
			}
			le.PutUint32(m.reg[0x664:], uint32(b[8])<<24|m.hw[b[8]>>4])
		}
		if a == 0x1e0 {
			m.reg[a+3] = 0
		}
		if a >= 0x1000 && a < 0x2000 {
			if len(m.fw) != int(m.reg[0x82]&7)*4096+a-0x1000 || n > 196 {
				panic("page")
			}
			m.fw = append(m.fw, b[8:]...)
		}
		if a == 0x80 {
			if m.reg[a]&1 != 0 {
				m.reg[a] &^= 4
			}
			if m.reg[a]&2 != 0 {
				m.reg[a] |= 64
			}
		}
		if len(m.fw) == len(microcode)-32 {
			m.reg[0x80] |= 4
		}
	default:
		panic("unknown control")
	}
	return len(b), nil
}
func device() *fake {
	m := &fake{dev: unhex("12010002ffffff40da0b7981000201020301"), cfg: unhex("0902270001010080320904000003ffffff00070581020002000705020200020007050302000200")}
	m.reg[6] = 2
	m.reg[0x10c] = 4
	m.reg[0xfe55] = 8
	m.reg[0x286] = 4
	// extended eFuse sectors 26 and 27, MAC at offset d7
	m.rom = []byte{0x4f, 0x37, 0, 2, 0x6f, 0x38, 1, 2, 3, 4, 5, 0, 255}
	return m
}
func TestUSB(t *testing.T) {
	if !matches("enabled control rw vid 0xbda did 0x8179") || matches("vid 0bda did 8178") {
		t.Fatal()
	}
	m := device()
	d := radio{ctrl: m}
	d.identify()
	if d.rx.num != 1 || len(d.tx) != 2 || d.tx[1].size != 512 || m.writes != 0 {
		t.Fatal()
	}
	m.dev[10] = 0
	mustFail(t, d.identify)
	if m.writes != 0 {
		t.Fatal("wrote to wrong device")
	}
	mustFail(t, func() { d.endpoints([]byte{0, 0}) })
}
func TestInitMock(t *testing.T) {
	m := device()
	d := radio{ctrl: m, debug: true}
	d.identify()
	d.start()
	d.tune(6)
	if d.self != (mac{2, 1, 2, 3, 4, 5}) || !bytes.Equal(m.fw, microcode[32:]) || m.reg[0xcf] != 0 || m.reg[0x840] != 6 || m.reg[0x100]&0xc0 != 0xc0 {
		t.Fatal("initialization")
	}
	if d.rd(0x608, 4) != 0x7000600f || d.rd(0x6a0, 4) != 0xffff || d.rd(0x6a4, 2) != 0xffff || d.rd(0x522, 1) != 255 || d.rd(0x60f, 1) != 4 || d.rd(0x10c, 2) != 0xfaf0 || d.rd(0xfe55, 1)&0x18 != 0x10 || d.rd(0x286, 1)&4 != 0 {
		t.Fatal("scan RX setup")
	}
	if d.rd(0xc04, 1) != 0x11 || d.rd(0x800, 4)&0x3000001 != 0x3000000 || d.readRF(0x18) != 0x7c06 || d.readRF(0) != 0x33e60 {
		t.Fatal("path A")
	}
	d.tune(13)
	if d.readRF(0x18) != 0x7c0d {
		t.Fatal("tune")
	}
	mustFail(t, func() { d.station(13) })
	d.tune(6)
	d.rom[18] = 20
	d.station(6)
	if d.rd(0x608, 4) != 0x700060ce || d.rd(0x102, 1)&3 != 2 || d.rd(0x522, 1) != 0 || d.rd(0x680, 2) != 0 {
		t.Fatal("station RX setup")
	}
	t.Logf("mock vendor writes %d, firmware payload %d", m.writes, len(m.fw))
	mustFail(t, func() { firmware([]byte{1}) })
}
func TestFrames(t *testing.T) {
	f := make([]byte, 36)
	f[0] = 128
	f[16] = 2
	f[34] = 17
	f = append(f, 0, 3, 'l', 'a', 'b', 3, 1, 6)
	f = append(f, stationRSN...)
	a, ok := beacon(f, 1)
	if !ok || a.ch != 6 || a.ssid != "lab" || !compatible(a.rsn) {
		t.Fatal(a)
	}
	a.rsn[18] |= 64
	if compatible(a.rsn) {
		t.Fatal("mandatory PMF")
	}
	b := make([]byte, 256)
	b[10] = 2
	le.PutUint32(b, 0x40000|uint32(len(f)))
	copy(b[56:], f)
	copy(b[128:], b[:128])
	b[1] |= 64
	n := 0
	d := radio{}
	d.frames(b, func(p []byte) {
		if !bytes.Equal(p, f) {
			t.Fatal()
		}
		n++
	})
	if n != 1 {
		t.Fatal(n)
	}
	for i := range b {
		d.frames(b[:i], func([]byte) {})
	}
	for i := range f {
		beacon(f[:i], 1)
	}
}
func TestTX(t *testing.T) {
	for _, n := range []int{32, 128, 480, 500} {
		b := descriptor(make([]byte, n), 512)
		var x uint16
		for j := 0; j < 32; j += 2 {
			x ^= le.Uint16(b[j:])
		}
		if x != 0 || len(b)%512 == 0 || int(le.Uint16(b)) != n {
			t.Fatal(n)
		}
	}
}
func TestWPA(t *testing.T) {
	if fmt.Sprintf("%x", pmk([]byte("password"), "IEEE")) != "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e" {
		t.Fatal("PMK")
	}
	c := unhex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")
	if !bytes.Equal(unwrap(series(16), c), unhex("00112233445566778899aabbccddeeff")) {
		t.Fatal("RFC 3394")
	}
	c[1] ^= 1
	if unwrap(series(16), c) != nil {
		t.Fatal("bad key accepted")
	}
}
func TestCCMP(t *testing.T) {
	c := ccm(series(16), series(13), series(22), series(39), false)
	if !bytes.Equal(c, unhex("1635b68b570cfc85529e39ac913910d7f3111631623867f134e6e441904fd504f5746d6bf18981fab2caa73f51495a")) {
		t.Fatal("AES-CCM")
	}
	s := session{tk: series(16)}
	b := make([]byte, 24)
	b[0] = 8
	b[1] = 2
	b = append(b, series(28)...)
	pkt := s.seal(b)
	pkt[39] ^= 1
	if s.open(pkt, 24) != nil {
		t.Fatal("bad MIC accepted")
	}
	pkt[39] ^= 1
	if !bytes.Equal(s.open(pkt, 24), b[24:]) || s.open(pkt, 24) != nil {
		t.Fatal("decrypt/replay")
	}
}
func TestDHCP(t *testing.T) {
	a := mac{2, 3, 4, 5, 6, 7}
	b := request(a, 39, lease{})
	b[28] = 2
	b[21] = 67
	b[23] = 68
	put(b[44:], 0xc0a80109)
	copy(b[268:], []byte{53, 1, 5, 54, 4, 192, 168, 1, 1, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 51, 4, 0, 0, 14, 16, 255})
	kind, l := parseDHCP(b, 39, a)
	if kind != 5 || l.addr.String() != "192.168.1.9" || l.seconds != 3600 || l.gw != l.server {
		t.Fatal(kind, l)
	}
	if kind, _ := parseDHCP(b, 38, a); kind != 0 {
		t.Fatal("xid")
	}
	for i := range b {
		parseDHCP(b[:i], 39, a)
	}
}
