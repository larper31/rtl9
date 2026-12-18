package main

import (
	"bytes"
	"io"
	"os"
)

// Binary, fixed prefix followed by 1..32 raw SSID bytes. Never parse rc.
const magic = "rtl9PMK1"

func saveProfile(path string, a network, key []byte) {
	if len(key) != 32 || a.ch < 1 || a.ch > 11 || len(a.ssid) < 1 || len(a.ssid) > 32 {
		fail("invalid profile")
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(e)
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	privateFile(f)
	b := make([]byte, 47+len(a.ssid))
	defer clear(b)
	copy(b, magic)
	b[8] = byte(a.ch)
	copy(b[9:15], a.id[:])
	copy(b[15:47], key)
	copy(b[47:], a.ssid)
	write(f, b)
	check(f.Close())
	ok = true
}
func privateFile(f *os.File) {
	st, e := f.Stat()
	check(e)
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		fail("profile must be private (chmod 600)")
	}
}
func loadProfile(path string) (network, []byte) {
	f, e := os.Open(path)
	check(e)
	defer f.Close()
	privateFile(f)
	b, e := io.ReadAll(io.LimitReader(f, 80))
	defer clear(b)
	check(e)
	if len(b) < 48 || len(b) > 79 || string(b[:8]) != magic || b[8] < 1 || b[8] > 11 {
		fail("invalid WPA2 profile")
	}
	return network{ssid: string(b[47:]), ch: int(b[8]), id: mac(b[9:15])}, bytes.Clone(b[15:47])
}
