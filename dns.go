package main

import (
	"fmt"
	"os"
)

// Only claim an empty network database. Do not edit records from other
// interfaces or remove a record that was changed during this session.
type dnsState struct {
	path     string
	owned    string
	previous string
}

func (s *dnsState) update(l lease) (string, error) {
	if !l.dns.valid() {
		return "no usable DNS address in DHCP lease", nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return "", err
	}
	if len(data) != 0 && string(data) != s.owned {
		s.owned = ""
		return "existing network database left unchanged", nil
	}
	record := fmt.Sprintf("ip=%s ipmask=%s ipgw=%s\n\tdns=%s\n", l.addr, l.mask, l.gw, l.dns)
	if string(data) != record {
		if err := s.replace(record); err != nil {
			return "", err
		}
		s.owned = record
		data, err = os.ReadFile(s.path)
		if err != nil {
			return "", err
		}
		if string(data) != record {
			return "", fmt.Errorf("readback mismatch")
		}
	}
	return fmt.Sprintf("DHCP DNS %s verified in %s", l.dns, s.path), nil
}

func (s *dnsState) replace(record string) error {
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if record == "" {
		return nil
	}
	_, err = f.WriteString(record)
	return err
}
func (s *dnsState) apply(l lease) {
	msg, err := s.update(l)
	if err != nil {
		msg = "configuration failed: " + err.Error()
	}
	if msg != s.previous {
		fmt.Println("DNS:", msg)
	}
	s.previous = msg
}
func (s *dnsState) close() {
	if s.owned == "" {
		return
	}
	data, err := os.ReadFile(s.path)
	if err == nil && string(data) == s.owned {
		err = s.replace("")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "DNS cleanup:", err)
	}
	s.owned = ""
}

// Like ip/ipconfig, notify the servers after changing the interface.
// While connected run this outside the packet loop, since a lookup
// can itself depend on packets flowing through the bridge.
func refreshNet(route bool) {
	paths := []string{"/net/cs"}
	if route {
		paths = append(paths, "/net/dns")
	}
	for _, path := range paths {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteString("refresh")
			f.Close()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s refresh: %v\n", path, err)
		}
	}
}
