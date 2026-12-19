// Minimal WPA2-Personal supplicant for a single CCMP association.
// Unsupported RSN variants fail closed. Only explicit -save persists a PMK.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"fmt"
	"os"
	"time"
)

var stationRSN = []byte{48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0}

func compatible(v []byte) bool {
	if len(v) < 18 || !bytes.Equal(v[:6], stationRSN[2:8]) {
		return false
	}
	v = v[6:]
	for _, suite := range []byte{4, 2} {
		if len(v) < 2 {
			return false
		}
		n := int(le.Uint16(v))
		v = v[2:]
		if n > len(v)/4 {
			return false
		}
		ok := false
		for i := 0; i < n; i++ {
			if be.Uint32(v) == 0xfac00|uint32(suite) {
				ok = true
			}
			v = v[4:]
		}
		if !ok {
			return false
		}
	}
	return len(v) == 0 || len(v) >= 2 && v[0]&0x40 == 0
}
func password() []byte {
	f, e := os.Open("/dev/cons")
	check(e)
	defer f.Close()
	ct, e := os.OpenFile("/dev/consctl", os.O_WRONLY, 0)
	check(e)
	defer ct.Close()
	write(ct, []byte("rawon"))
	defer ct.Write([]byte("rawoff"))
	fmt.Print("WPA2 passphrase (hidden): ")
	defer fmt.Println()
	p := make([]byte, 0, 63)
	var k [1]byte
	for {
		_, e := f.Read(k[:])
		check(e)
		switch k[0] {
		case 10, 13:
			if len(p) < 8 {
				fail("passphrase too short")
			}
			return p
		case 8, 127:
			if len(p) > 0 {
				p[len(p)-1] = 0
				p = p[:len(p)-1]
			}
		case 21:
			clear(p)
			p = p[:0]
		default:
			if k[0] < 32 || k[0] > 126 || len(p) >= 63 {
				fail("expected 8-63 ASCII characters")
			}
			p = append(p, k[0])
		}
	}
}
func digest(k []byte, parts ...[]byte) []byte {
	h := hmac.New(sha1.New, k)
	for _, v := range parts {
		h.Write(v)
	}
	return h.Sum(nil)
}
func pmk(p []byte, s string) []byte {
	var b []byte
	for i := byte(1); i <= 2; i++ {
		v := digest(p, []byte(s), []byte{0, 0, 0, i})
		x := bytes.Clone(v)
		for j := 1; j < 4096; j++ {
			v = digest(p, v)
			subtle.XORBytes(x, x, v)
		}
		b = append(b, x...)
	}
	return b[:32]
}
func ptk(k []byte, a, b mac, n, m []byte) []byte {
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	if bytes.Compare(n, m) > 0 {
		n, m = m, n
	}
	var out []byte
	for i := byte(0); i < 3; i++ {
		out = append(out, digest(k, []byte("Pairwise key expansion\x00"), a[:], b[:], n, m, []byte{i})...)
	}
	return out[:48]
}

// RFC 3394 integrity-checked AES key unwrap.
func unwrap(k, c []byte) []byte {
	if len(c) < 24 || len(c)%8 != 0 {
		return nil
	}
	a, e := aes.NewCipher(k)
	check(e)
	r := bytes.Clone(c)
	var b [16]byte
	n := len(c)/8 - 1
	for j := 5; j >= 0; j-- {
		for i := n; i > 0; i-- {
			be.PutUint64(b[:], be.Uint64(r)^uint64(j*n+i))
			copy(b[8:], r[i*8:])
			a.Decrypt(b[:], b[:])
			copy(r, b[:8])
			copy(r[i*8:], b[8:])
		}
	}
	if subtle.ConstantTimeCompare(r[:8], bytes.Repeat([]byte{166}, 8)) != 1 {
		return nil
	}
	return r[8:]
}

type session struct {
	tk, gtk []byte
	gid     byte
	tx      uint64
	rx      [2][17]uint64

	// Only the current association holds these. control = KCK || KEK.
	control, master, rsn, anonce []byte
	replay                       uint64
	pending                      *pairwiseUpdate
}

func (s *session) erase() {
	s.cancelUpdate()
	clear(s.control)
	clear(s.master)
	clear(s.tk)
	clear(s.gtk)
}

type groupKey struct {
	id    byte
	key   []byte
	floor uint64
}

// Called only after checking the EAPOL MIC. Pairwise M3 must also carry
// the RSN IE from the beacon. Group G1 may carry just a GTK KDE.
func decodeGroup(kek, body, rsn []byte, requireRSN bool) (groupKey, bool) {
	plain := unwrap(kek, body[99:])
	if plain == nil {
		return groupKey{}, false
	}
	defer clear(plain)
	var gtk []byte
	matched := false
	for len(plain) > 0 {
		// 802.11 key data padding is 0xdd followed by zeroes.
		if plain[0] == 221 && (len(plain) == 1 || plain[1] == 0) {
			for _, b := range plain[1:] {
				if b != 0 {
					return groupKey{}, false
				}
			}
			break
		}
		if len(plain) < 2 || int(plain[1]) > len(plain)-2 {
			return groupKey{}, false
		}
		t, n := plain[0], int(plain[1])
		v := plain[2 : 2+n]
		plain = plain[2+n:]
		if t == 48 {
			if matched || !bytes.Equal(v, rsn) {
				return groupKey{}, false
			}
			matched = true
		}
		if t == 221 && n >= 4 && be.Uint32(v) == 0xfac01 {
			if gtk != nil || n != 22 || v[4]&3 == 0 {
				return groupKey{}, false
			}
			gtk = v[4:]
		}
	}
	if requireRSN && !matched || gtk == nil {
		return groupKey{}, false
	}
	return groupKey{gtk[0] & 3, bytes.Clone(gtk[2:]), le.Uint64(body[65:]) & 0xffffffffffff}, true
}

func (s *session) setGroup(g groupKey) {
	// Never reset a PN on a retransmission or on a pairwise refresh
	// carrying the same group key.
	same := hmac.Equal(s.gtk, g.key)
	if same {
		clear(g.key)
	} else {
		clear(s.gtk)
		s.gtk = g.key
	}
	s.gid = g.id
	for i, old := range s.rx[1] {
		if !same || g.floor > old {
			s.rx[1][i] = g.floor
		}
	}
}

// Bound the authenticated part to the declared EAPOL length, excluding
// any link-layer padding.
func keyMessage(p []byte) []byte {
	if len(p) < 99 || p[1] != 3 || p[4] != 2 {
		return nil
	}
	n := 4 + int(be.Uint16(p[2:]))
	if n > len(p) || n != 99+int(be.Uint16(p[97:])) {
		return nil
	}
	return p[:n]
}

func validMIC(key, p []byte) bool {
	b := bytes.Clone(p)
	clear(b[81:97])
	return hmac.Equal(p[81:97], digest(key[:16], b)[:16])
}

func (s *session) setPairwise(key, p []byte, g groupKey) {
	clear(s.tk)
	clear(s.control)
	s.control = bytes.Clone(key[:32])
	s.tk = bytes.Clone(key[32:48])
	s.anonce = bytes.Clone(p[17:49])
	s.replay = be.Uint64(p[9:])
	s.tx = 0
	clear(s.rx[0][:])
	s.setGroup(g)
}
func eapReply(k, msg []byte, info uint16, nonce, ie []byte) []byte {
	b := make([]byte, 99)
	b[0] = 2
	b[1] = 3
	b[4] = 2
	be.PutUint16(b[2:], uint16(95+len(ie)))
	be.PutUint16(b[5:], info)
	copy(b[9:17], msg[9:17])
	copy(b[17:49], nonce)
	be.PutUint16(b[97:], uint16(len(ie)))
	b = append(b, ie...)
	copy(b[81:97], digest(k[:16], b)[:16])
	return b
}
func (d *radio) handshake(a network, master []byte) {
	d.stage = "WPA2"
	sn := make([]byte, 32)
	_, e := rand.Read(sn)
	check(e)
	defer clear(sn)
	d.negotiate(a, master, sn)
}
func (d *radio) negotiate(a network, master, sn []byte) {
	var an, key []byte
	var counter uint64
	defer clear(master)
	defer func() { clear(key) }()
	end := time.Now().Add(12 * time.Second)
	for d.sec == nil && time.Now().Before(end) {
		d.receive(func(f []byte) {
			if d.sec != nil || !d.fromAP(f) {
				return
			}
			d.payload(f, func(src mac, t uint16, p []byte) {
				if t != 0x888e || src != d.ap {
					return
				}
				p = keyMessage(p)
				if p == nil {
					return
				}
				replay := be.Uint64(p[9:])
				flags := be.Uint16(p[5:])
				nonce := p[17:49]
				switch flags {
				case 0x008a:
					if an == nil {
						an = bytes.Clone(nonce)
						key = ptk(master, d.self, d.ap, an, sn)
					}
					if !bytes.Equal(an, nonce) || replay < counter {
						return
					}
					counter = replay
					d.log("WPA2 received M1, sending M2")
					d.transmit(d.ap, t, eapReply(key, p, 0x010a, sn, stationRSN))
				case 0x13ca:
					if an == nil || replay <= counter || !bytes.Equal(an, nonce) || be.Uint16(p[7:]) != 16 {
						return
					}
					if !validMIC(key, p) {
						d.log("WPA2 rejected M3 MIC")
						return
					}
					g, ok := decodeGroup(key[16:32], p, a.rsn, true)
					if !ok {
						apFail("RSN or GTK mismatch")
					}
					d.log("WPA2 verified M3, sending M4")
					d.transmit(d.ap, t, eapReply(key, p, 0x030a, nil, nil))
					s := &session{master: bytes.Clone(master), rsn: bytes.Clone(a.rsn)}
					s.setPairwise(key, p, g)
					d.sec = s
				}
			})
		})
	}
	if d.sec == nil {
		apFail("handshake timeout, check WPA2-PSK/CCMP and passphrase")
	}
	fmt.Println("WPA2 handshake completed")
}
