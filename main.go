package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func run(d *radio) {
	id := flag.String("d", "", "USB address from /dev/usbevent")
	ch := flag.Int("c", 0, "channel for scan or join")
	route := flag.Bool("route", false, "set default IPv4 route during session (offline host only)")
	flag.BoolVar(&d.debug, "v", false, "log USB, RF, RX descriptors and per-channel counters to stderr")
	save := flag.String("save", "", "create private WPA2 profile after DHCP and exit")
	flag.Parse()
	mode := flag.Arg(0)
	if mode == "" {
		mode = "probe"
	}
	connect := mode == "open" || mode == "wpa2"
	valid := (mode == "probe" || mode == "scan") && flag.NArg() <= 1 && !*route && *ch >= 0 && *ch <= 13
	if connect {
		valid = flag.NArg() == 3 && *ch >= 1 && *ch <= 11 && len(flag.Arg(1)) > 0 && len(flag.Arg(1)) <= 32 && len(flag.Arg(2)) == 17
	}
	ssid, bssid := flag.Arg(1), strings.ToLower(flag.Arg(2))
	if mode == "wpa2" && flag.NArg() == 2 && *ch >= 0 && *ch <= 11 && len(ssid) > 0 && len(ssid) <= 32 {
		valid = true
	}
	var master []byte
	if mode == "auto" && flag.NArg() == 2 && *ch == 0 && *save == "" {
		d.stage = "profile"
		a, k := loadProfile(flag.Arg(1))
		master = k
		defer clear(master)
		*ch, ssid, bssid = 0, a.ssid, ""
		mode, connect, valid = "wpa2", true, true
	}
	if !valid || (*save != "" && (mode != "wpa2" || *route)) {
		fail("rtl9 [-v] [-d N] [-c CH] [probe | scan] or rtl9 [-v] [-d N] [-route] -c CH {wpa2|open} SSID BSSID or rtl9 -save FILE -c CH wpa2 SSID [BSSID] or rtl9 [-route] auto FILE")
	}
	d.root = locate(*id)
	ctl, e := os.OpenFile(d.root+".0/data", os.O_RDWR, 0)
	check(e)
	defer ctl.Close()
	d.ctrl = ctl
	d.identify()
	fmt.Printf("%s 0bda:8179 in=%v out=%v\n", d.root, d.rx, d.tx)
	cfg := d.rd(0xf0, 4)
	fmt.Printf("SYS_CFG=%08x CR=%04x MCUFWDL=%02x\n", cfg, d.rd(0x100, 2), d.rd(0x80, 1))
	if cfg == 0xffffffff || cfg == 0xeaeaeaea {
		fail("invalid register access")
	}
	if mode == "probe" {
		return
	}
	d.stage = "USB configuration"
	d.configureUSB()
	d.stage = "bulk IN"
	d.in = d.bulk(d.rx, true)
	defer d.in.Close()
	d.checkIN()
	if connect {
		d.stage = "bulk OUT"
		d.out = d.bulk(d.tx[0], false)
		defer d.out.Close()
		d.dataout = d.out
		if len(d.tx) > 1 {
			d.dataout = d.bulk(d.tx[len(d.tx)-1], false)
			defer d.dataout.Close()
		}
	}
	defer func() {
		// Best effort when the dongle is unplugged during a command.
		defer func() {
			if v := recover(); v != nil {
				fmt.Fprintln(os.Stderr, "radio shutdown:", v)
			}
		}()
		d.wr(0x522, 1, 255)
		d.mod(0x100, 2, 0xc0, 0)
		d.wr(31, 1, 0)
	}()
	d.start()
	stop := d.startReader(d.in)
	defer stop()
	a := d.discover(*ch, ssid, bssid)
	if mode == "scan" {
		return
	}
	if mode == "wpa2" {
		if !a.privacy || !compatible(a.rsn) {
			fail("requires WPA2 PSK, CCMP group and pairwise, no mandatory PMF")
		}
		if master == nil {
			p := password()
			master = pmk(p, a.ssid)
			clear(p)
			defer clear(master)
		}
	} else if a.privacy {
		fail("protected AP refused in open mode")
	}
	d.stats = rxStats{}
	d.since = time.Now()
	defer func() { d.log("%s %s", d.stage, d.stats) }()
	d.join(a)
	if mode == "wpa2" {
		d.handshake(a, master)
		defer d.sec.erase()
	}
	l := d.dhcp()
	if *save != "" {
		d.stage = "save profile"
		saveProfile(*save, a, d.sec.master)
		fmt.Println("WPA2 profile saved")
		return
	}
	d.bridge(l, *route)
}
func main() {
	d := &radio{stage: "probe"}
	defer func() {
		if v := recover(); v != nil {
			if e, ok := v.(fault); ok {
				fmt.Fprintf(os.Stderr, "rtl9: %s: %v\n", d.stage, e)
				os.Exit(1)
			}
			panic(v)
		}
	}()
	run(d)
}
