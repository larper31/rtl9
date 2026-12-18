package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"time"
)

// The existing PTK remains active until the AP proves possession of
// the new key and we submit M4 using the old CCMP association.
type pairwiseUpdate struct {
	anonce, snonce, key []byte
	counter             uint64
	until               time.Time
}

func (s *session) cancelUpdate() {
	if u := s.pending; u != nil {
		clear(u.snonce)
		clear(u.key)
		s.pending = nil
	}
}

// Only called for CCMP-authenticated unicast EAPOL from the associated AP.
// Unknown or malformed messages never go to the IP stack or replace keys.
func (d *radio) rekey(p []byte) {
	s := d.sec
	p = keyMessage(p)
	if p == nil {
		d.log("WPA2 ignoring non-key or malformed EAPOL")
		return
	}
	flags := be.Uint16(p[5:])
	counter := be.Uint64(p[9:])
	d.log("WPA2 EAPOL-Key flags=%04x", flags)
	if counter <= s.replay {
		d.log("WPA2 stale EAPOL-Key")
		return
	}
	if s.pending != nil && time.Now().After(s.pending.until) {
		s.cancelUpdate()
	}
	switch flags {
	case 0x1382: // RSN group message 1/2, SHA1 MIC, encrypted key data
		if !validMIC(s.control, p) {
			d.log("WPA2 G1 rejected MIC")
			return
		}
		g, ok := decodeGroup(s.control[16:], p, s.rsn, false)
		if !ok {
			d.log("WPA2 G1 rejected key data")
			return
		}
		d.transmit(d.ap, 0x888e, eapReply(s.control, p, 0x0302, nil, nil))
		s.setGroup(g)
		s.replay = counter
		d.log("WPA2 GTK accepted id=%d, G2 sent", s.gid)

	case 0x008a, 0x028a: // pairwise M1
		an := p[17:49]
		if be.Uint16(p[7:]) != 16 || bytes.Equal(an, s.anonce) {
			return
		}
		u := s.pending
		if u != nil && counter <= u.counter {
			return
		}
		if u == nil || !bytes.Equal(an, u.anonce) {
			s.cancelUpdate()
			sn := make([]byte, 32)
			_, err := rand.Read(sn)
			check(err)
			u = &pairwiseUpdate{anonce: bytes.Clone(an), snonce: sn,
				key: ptk(s.master, d.self, d.ap, an, sn), until: time.Now().Add(12 * time.Second)}
			s.pending = u
		}
		u.counter = counter
		d.transmit(d.ap, 0x888e, eapReply(u.key, p, 0x010a, u.snonce, stationRSN))
		d.log("WPA2 pairwise rekey M2 sent")

	case 0x13ca: // pairwise M3
		u := s.pending
		if u == nil || counter <= u.counter || be.Uint16(p[7:]) != 16 || !bytes.Equal(p[17:49], u.anonce) {
			d.log("WPA2 unexpected rekey M3")
			return
		}
		if !validMIC(u.key, p) || hmac.Equal(u.key[32:48], s.tk) {
			d.log("WPA2 rejected rekey M3")
			return
		}
		g, ok := decodeGroup(u.key[16:32], p, s.rsn, true)
		if !ok {
			d.log("WPA2 rekey M3 rejected key data")
			return
		}
		d.transmit(d.ap, 0x888e, eapReply(u.key, p, 0x030a, nil, nil))
		s.setPairwise(u.key, p, g)
		s.cancelUpdate()
		d.log("WPA2 pairwise rekey complete, M4 sent")
	default:
		d.log("WPA2 unsupported EAPOL-Key flags=%04x", flags)
	}
}
