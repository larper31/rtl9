package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"
)

type ip uint32

func (p ip) String() string {
	return fmt.Sprintf("%d.%d.%d.%d", p>>24, byte(p>>16), byte(p>>8), byte(p))
}
func (p ip) valid() bool { return p>>24 != 0 && p>>24 != 127 && p>>24 < 224 }
func get(b []byte) ip    { return ip(be.Uint32(b)) }
func put(b []byte, p ip) { be.PutUint32(b, uint32(p)) }

var broadcast = mac{255, 255, 255, 255, 255, 255}

type lease struct {
	addr, mask, gw, server, dns ip
	seconds, t1, t2             uint32
}

func sum(b []byte) uint16 {
	var n uint32
	for len(b) >= 2 {
		n += uint32(be.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		n += uint32(b[0]) << 8
	}
	for n > 65535 {
		n = n>>16 + n&65535
	}
	return ^uint16(n)
}
func request(self mac, id uint32, offer lease) []byte {
	return dhcpPacket(self, id, offer, false, false)
}
func dhcpPacket(self mac, id uint32, offer lease, renew, rebind bool) []byte {
	b := make([]byte, 240)
	b[0] = 1
	b[1] = 1
	b[2] = 6
	be.PutUint32(b[4:], id)
	b[10] = 128
	copy(b[28:], self[:])
	be.PutUint32(b[236:], 0x63825363)
	if renew {
		b[10] = 0
		put(b[12:], offer.addr)
		b = append(b, 53, 1, 3)
	} else if offer.addr == 0 {
		b = append(b, 53, 1, 1)
	} else {
		b = append(b, 53, 1, 3, 50, 4)
		b = be.AppendUint32(b, uint32(offer.addr))
		b = append(b, 54, 4)
		b = be.AppendUint32(b, uint32(offer.server))
	}
	b = append(b, 61, 7, 1)
	b = append(b, self[:]...)
	b = append(b, 55, 4, 1, 3, 6, 51, 255)
	for len(b) < 300 {
		b = append(b, 0)
	}
	p := make([]byte, 28)
	p[0] = 0x45
	p[8] = 64
	p[9] = 17
	put(p[16:], 0xffffffff)
	if renew {
		put(p[12:], offer.addr)
		if !rebind {
			put(p[16:], offer.server)
		}
	}
	be.PutUint16(p[2:], uint16(len(b)+28))
	be.PutUint16(p[10:], sum(p[:20]))
	be.PutUint16(p[20:], 68)
	be.PutUint16(p[22:], 67)
	be.PutUint16(p[24:], uint16(len(b)+8))
	return append(p, b...)
}
func parseDHCP(p []byte, id uint32, self mac) (byte, lease) {
	var l lease
	if len(p) < 268 || p[0] != 0x45 || p[9] != 17 || be.Uint16(p[6:])&0x3fff != 0 || sum(p[:20]) != 0 || be.Uint16(p[20:]) != 67 || be.Uint16(p[22:]) != 68 {
		return 0, l
	}
	n := 20 + int(be.Uint16(p[24:]))
	if n < 268 || n > len(p) || int(be.Uint16(p[2:])) != n {
		return 0, l
	}
	if be.Uint16(p[26:]) != 0 {
		pseudo := append([]byte{}, p[12:20]...)
		pseudo = append(pseudo, 0, 17, p[24], p[25])
		if sum(append(pseudo, p[20:n]...)) != 0 {
			return 0, l
		}
	}
	b := p[28:n]
	if b[0] != 2 || b[1] != 1 || b[2] != 6 || be.Uint32(b[4:]) != id || mac(b[28:34]) != self || be.Uint32(b[236:]) != 0x63825363 {
		return 0, l
	}
	l.addr = get(b[16:])
	var kind byte
	for v := b[240:]; len(v) > 0; {
		code := v[0]
		v = v[1:]
		if code == 255 {
			return kind, l
		}
		if code == 0 {
			continue
		}
		if len(v) == 0 || int(v[0]) >= len(v) {
			break
		}
		size := int(v[0])
		opt := v[1 : 1+size]
		v = v[1+size:]
		if code == 53 && size == 1 {
			kind = opt[0]
		}
		if size < 4 {
			continue
		}
		switch code {
		case 1:
			l.mask = get(opt)
		case 3:
			l.gw = get(opt)
		case 6:
			l.dns = get(opt)
		case 51:
			l.seconds = be.Uint32(opt)
		case 58:
			l.t1 = be.Uint32(opt)
		case 59:
			l.t2 = be.Uint32(opt)
		case 54:
			l.server = get(opt)
		}
	}
	return 0, l
}
func (d *radio) dhcp() lease {
	d.stage = "DHCP"
	var seed [4]byte
	_, e := rand.Read(seed[:])
	check(e)
	id := be.Uint32(seed[:])
	var l lease
	for _, want := range []byte{2, 5} {
		found := false
		for i := 0; i < 4 && !found; i++ {
			d.transmit(broadcast, 0x800, request(d.self, id, l))
			end := time.Now().Add(2 * time.Second)
			for !found && time.Now().Before(end) {
				d.receive(func(f []byte) {
					d.payload(f, func(_ mac, kind uint16, p []byte) {
						if kind != 0x800 || found {
							return
						}
						t, o := parseDHCP(p, id, d.self)
						if t != want || !o.addr.valid() || !o.server.valid() {
							return
						}
						if want == 5 && (l.addr != o.addr || l.server != o.server) {
							return
						}
						if want == 5 && !o.dns.valid() {
							o.dns = l.dns
						}
						d.log("DHCP received type=%d", t)
						l = o
						found = true
					})
				})
			}
		}
		if !found {
			apFail("no DHCP message type %d", want)
		}
	}
	if l.mask == 0 || uint32(^l.mask)&(uint32(^l.mask)+1) != 0 || !l.gw.valid() || l.gw&l.mask != l.addr&l.mask || l.gw == l.addr || l.seconds < 10 {
		apFail("invalid or incomplete DHCP lease")
	}
	return l
}
func arp(op byte, self mac, src ip, dst mac, target ip) []byte {
	b := make([]byte, 28)
	copy(b, []byte{0, 1, 8, 0, 6, 4, 0, op})
	copy(b[8:], self[:])
	put(b[14:], src)
	copy(b[18:], dst[:])
	put(b[24:], target)
	return b
}

func (d *radio) bridge(l lease, route bool) {
	d.stage = "9front ipifc"
	ctl, e := os.OpenFile("/net/ipifc/clone", os.O_RDWR, 0)
	check(e)
	defer ctl.Close()
	var name [64]byte
	n, e := ctl.Read(name[:])
	check(e)
	idx, e := strconv.Atoi(strings.TrimSpace(string(name[:n])))
	check(e)
	write(ctl, []byte("bind pkt"))
	defer refreshNet(route)
	defer ctl.Write([]byte("unbind"))
	write(ctl, []byte(fmt.Sprintf("add %s %s %s 1500", l.addr, l.mask, l.addr&l.mask)))
	dev := fmt.Sprintf("/net/ipifc/%d/data", idx)
	fd, e := os.OpenFile(dev, os.O_RDWR, 0)
	check(e)
	defer fd.Close()
	var guard *routeGuard
	dns := dnsState{path: "/net/ndb"}
	var retry time.Time
	if route {
		guard = newRouteGuard(l.gw, idx)
		defer guard.close()
		defer dns.close()
		guard.poll(time.Now())
		if guard.active {
			dns.apply(l)
		}
		retry = time.Now().Add(5 * time.Second)
	}
	go refreshNet(route)
	fmt.Printf("ipifc %d  IP %s  gateway %s  DNS %s  lease %ds\n", idx, l.addr, l.gw, l.dns, l.seconds)
	fmt.Printf("Keep rtl9 running. Test in another window: ip/ping %s\n", l.gw)
	d.log("IPv4 default route requested=%t", route)
	d.stage = "IPv4"
	start := time.Now()
	lastAP := start
	next, t2, end := deadlines(start, l)
	var xid uint32
	renewing := false
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	outgoing := make(chan []byte, 64)
	errors := make(chan error, 1)
	go func() {
		for {
			p := make([]byte, 4096)
			n, e := fd.Read(p)
			if e != nil {
				errors <- e
				return
			}
			outgoing <- p[:n]
		}
	}()
	cache := make(map[ip]mac)
	pending := make(map[ip][][]byte)
	last := make(map[ip]time.Time)
	var txIP, rxIP, txARP, rxARP bool
	send := func(p []byte) {
		if len(p) < 20 || len(p) > 1500 || p[0]>>4 != 4 {
			return
		}
		if !txIP {
			txIP = true
			fmt.Printf("IPv4 first packet from ipifc proto=%d len=%d\n", p[9], len(p))
		}
		target := get(p[16:])
		if target == 0xffffffff || target == l.addr|^l.mask {
			d.transmit(broadcast, 0x800, p)
			return
		}
		if !target.valid() {
			return
		}
		if target&l.mask != l.addr&l.mask {
			target = l.gw
		}
		if m, ok := cache[target]; ok {
			d.transmit(m, 0x800, p)
			return
		}
		if len(pending) >= 64 && pending[target] == nil {
			return
		}
		if len(pending[target]) < 8 {
			pending[target] = append(pending[target], p)
		}
		if time.Since(last[target]) > time.Second {
			d.transmit(broadcast, 0x806, arp(1, d.self, l.addr, mac{}, target))
			if !txARP {
				txARP = true
				fmt.Printf("ARP first request sent\n")
			}
			last[target] = time.Now()
		}
	}
	input := func(src mac, t uint16, p []byte) {
		if renewing && t == 0x800 {
			kind, o := parseDHCP(p, xid, d.self)
			now := time.Now()
			if (kind == 5 || kind == 6) && o.server.valid() && (o.server == l.server || !now.Before(t2)) {
				if kind == 6 {
					fail("DHCP NAK")
				}
				if o.seconds < 10 || (o.addr != 0 && o.addr != l.addr) || (o.mask != 0 && o.mask != l.mask) || (o.gw != 0 && o.gw != l.gw) {
					fail("DHCP configuration changed")
				}
				l.seconds, l.server, l.t1, l.t2 = o.seconds, o.server, o.t1, o.t2
				if o.dns.valid() && o.dns != l.dns {
					l.dns = o.dns
					if route && guard.active {
						dns.apply(l)
						go refreshNet(true)
					}
				}
				next, t2, end = deadlines(now, l)
				renewing = false
				fmt.Printf("DHCP renewed %ds\n", l.seconds)
				return
			}
		}
		if t == 0x800 && len(p) >= 20 && len(p) <= 1500 && p[0]>>4 == 4 && get(p[16:]) == l.addr {
			write(fd, p)
			if !rxIP {
				rxIP = true
				fmt.Printf("IPv4 first packet to ipifc proto=%d len=%d\n", p[9], len(p))
			}
		}
		if t != 0x806 || len(p) < 28 || be.Uint32(p) != 0x00010800 || be.Uint16(p[4:]) != 0x0604 || get(p[24:]) != l.addr || mac(p[8:14]) != src || src[0]&1 != 0 {
			return
		}
		who := get(p[14:])
		if !who.valid() || who&l.mask != l.addr&l.mask {
			return
		}
		if be.Uint16(p[6:]) == 1 {
			d.transmit(src, 0x806, arp(2, d.self, l.addr, src, who))
		}
		if be.Uint16(p[6:]) == 2 && mac(p[18:24]) == d.self && pending[who] != nil {
			if len(cache) > 256 {
				clear(cache)
			}
			if !rxARP {
				rxARP = true
				fmt.Printf("ARP first reply received\n")
			}
			cache[who] = src
			for _, p := range pending[who] {
				d.transmit(src, 0x800, p)
			}
			delete(pending, who)
			delete(last, who)
		}
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		now := time.Now()
		if !now.Before(end) {
			fail("DHCP expired")
		}
		if now.Sub(lastAP) > 30*time.Second {
			fail("AP silent for 30s")
		}
		if !now.Before(next) {
			if !renewing {
				var seed [4]byte
				_, err := rand.Read(seed[:])
				check(err)
				xid = be.Uint32(seed[:])
				renewing = true
			}
			rebind := !now.Before(t2)
			send(dhcpPacket(d.self, xid, l, true, rebind))
			limit := t2
			if rebind {
				limit = end
			}
			next = now.Add(max(time.Second*60, limit.Sub(now)/2))
			if next.After(limit) {
				next = limit
			}
			d.log("DHCP renewal rebind=%t", rebind)
		}
		select {
		case <-interrupt:
			return
		case e := <-errors:
			check(e)
		case p := <-outgoing:
			send(p)
		case t := <-d.ready:
			d.consume(t, func(f []byte) {
				if len(f) >= 24 && mac(f[10:]) == d.ap && (f[0] == 0x80 || f[0]&12 == 8) {
					lastAP = time.Now()
				}
				d.payload(f, input)
			})
		case <-tick.C:
			if route {
				now := time.Now()
				wasActive := guard.active
				installed := guard.poll(now)
				if installed || (!wasActive && guard.active) || (!retry.IsZero() && !now.Before(retry)) {
					if guard.active {
						dns.apply(l)
					}
					retry = time.Time{}
					go refreshNet(true)
				}
			}
		}
	}
}
func deadlines(start time.Time, l lease) (time.Time, time.Time, time.Time) {
	total := time.Duration(l.seconds) * time.Second
	a, b := time.Duration(l.t1)*time.Second, time.Duration(l.t2)*time.Second
	if a == 0 {
		a = total / 2
	}
	if b == 0 {
		b = total - total/8
	}
	if a >= b || b >= total {
		a, b = total/2, total-total/8
	}
	return start.Add(a), start.Add(b), start.Add(total)
}
