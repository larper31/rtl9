// IEEE 802.11 CCMP with 13-byte nonce and 8-byte tag. Go AES block
// primitive, RFC 3610 CCM. Only three-address data frames are supported.
package main

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
)

func ccm(key, nonce, aad, p []byte, decrypt bool) []byte {
	if len(nonce) != 13 || len(aad) > 30 || len(p) > 65535 {
		return nil
	}
	block, e := aes.NewCipher(key)
	check(e)
	var b, tag, ctr, stream, mask [16]byte
	b[0] = 0x59
	copy(b[1:], nonce)
	ctr[0] = 1
	copy(ctr[1:], nonce)
	block.Encrypt(mask[:], ctr[:])
	var auth [32]byte
	binary.BigEndian.PutUint16(auth[:], uint16(len(aad)))
	copy(auth[2:], aad)
	if decrypt && len(p) < 8 {
		return nil
	}
	n := len(p)
	if decrypt {
		n -= 8
	}
	be.PutUint16(b[14:], uint16(n))
	block.Encrypt(tag[:], b[:])
	for i := 0; i < 32; i += 16 {
		subtle.XORBytes(tag[:], tag[:], auth[i:i+16])
		block.Encrypt(tag[:], tag[:])
	}
	out := make([]byte, n+8)
	for i := 0; i < n; i += 16 {
		j := min(n, i+16)
		be.PutUint16(ctr[14:], uint16(i/16+1))
		block.Encrypt(stream[:], ctr[:])
		subtle.XORBytes(out[i:j], p[i:j], stream[:])
		plain := p[i:j]
		if decrypt {
			plain = out[i:j]
		}
		subtle.XORBytes(tag[:], tag[:], plain)
		block.Encrypt(tag[:], tag[:])
	}
	subtle.XORBytes(out[n:], tag[:8], mask[:8])
	if decrypt {
		if subtle.ConstantTimeCompare(out[n:], p[n:]) != 1 {
			clear(out)
			return nil
		}
		return out[:n]
	}
	return out
}
func fields(h []byte, pn uint64) ([]byte, []byte) {
	var nonce [13]byte
	copy(nonce[1:7], h[10:16])
	for i := 0; i < 6; i++ {
		nonce[12-i] = byte(pn >> (8 * i))
	}
	aad := []byte{h[0] & 0x8f, h[1] & 0xc7}
	aad = append(aad, h[4:22]...)
	aad = append(aad, h[22]&15, 0)
	if h[0]&128 != 0 {
		nonce[0] = h[24] & 15
		aad = append(aad, nonce[0], 0)
	}
	return nonce[:], aad
}
func (s *session) seal(f []byte) []byte {
	if s.tx >= 1<<48-1 {
		fail("CCMP counter exhausted")
	}
	s.tx++
	p := s.tx
	h := bytesHeader(f)
	h[1] |= 64
	nonce, aad := fields(h, p)
	pkt := append(h, byte(p), byte(p>>8), 0, 32, byte(p>>16), byte(p>>24), byte(p>>32), byte(p>>40))
	return append(pkt, ccm(s.tk, nonce, aad, f[24:], false)...)
}
func bytesHeader(f []byte) []byte { return append([]byte(nil), f[:24]...) }
func (s *session) open(f []byte, off int) []byte {
	if len(f) < off+16 || f[1]&64 == 0 {
		return nil
	}
	b := f[off:]
	if b[2] != 0 || b[3]&63 != 32 {
		return nil
	}
	key, group, gid := s.tk, 0, byte(0)
	if f[4]&1 != 0 {
		key, group, gid = s.gtk, 1, s.gid
	}
	if b[3]>>6 != gid {
		return nil
	}
	tid := 16
	if off == 26 {
		if f[24]&128 != 0 {
			return nil
		}
		tid = int(f[24] & 15)
	}
	p := uint64(le.Uint16(b)) | uint64(le.Uint32(b[4:]))<<16
	if p <= s.rx[group][tid] {
		return nil
	}
	nonce, aad := fields(f, p)
	plain := ccm(key, nonce, aad, b[8:], true)
	if plain != nil {
		s.rx[group][tid] = p
	}
	return plain
}
