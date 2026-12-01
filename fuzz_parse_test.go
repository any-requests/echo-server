package main

import (
	"testing"
)

// The ClientHello parser sees attacker-controlled bytes on every TLS
// connection, and a panic there crashes the whole process (there is no
// per-connection recover). This fuzz target drives the parsing and the
// JA3/JA4 derivations with arbitrary input.
func FuzzParseClientHello(f *testing.F) {
	seeds := [][]byte{
		[]byte("garbage"),
		{0x16, 0x03, 0x01},
		{0x01, 0x00, 0x00, 0x00},
		{0x01, 0x00, 0x01, 0x00, 0x03, 0x03, 0x00},
		{0x01, 0x00, 0x00, 0x10, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		_ = parseClientHello(raw)
		_, _, _, _ = parseClientHelloFields(raw)
		_, _ = computeJA3(raw)
		info := &ClientHelloInfo{}
		populateClientHelloWith(info, raw)
	})
}

// The HTTP/2 sniffer parses attacker-controlled frame bytes on every h2
// connection. It must never panic on a malformed frame stream (bad lengths,
// truncated CONTINUATION, HPACK garbage). feed() drives the frame parser and
// does not touch Conn, so a nil connection is fine.
func FuzzH2SniffFeed(f *testing.F) {
	pref := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	f.Add(pref)
	f.Add(append(append([]byte{}, pref...), 0xff, 0xff, 0xff, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00))
	f.Add(append(append([]byte{}, pref...), 0x00, 0x00, 0x05, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00))
	f.Fuzz(func(t *testing.T, data []byte) {
		s := newH2SniffConn(nil, newH2Capture())
		s.feed(data)
		// Also exercise the fingerprint renderers, which walk the recorded
		// maps/slices and could index out of bounds on partial state.
		_ = s.cap.fingerprint("GET", "/")
		_ = s.cap.settingsString()
		_ = s.cap.priorityString()
	})
}
