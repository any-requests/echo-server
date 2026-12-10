package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// HTTP/2 fingerprinting.
//
// A TLS fingerprint (JA3/JA4) identifies the TLS stack; the HTTP/2 layer has an
// independent fingerprint that survives TLS impersonation. Anti-bot vendors
// (Akamai first among them) fingerprint clients on:
//
//  1. the SETTINGS frame: which setting IDs are sent, in what order, with what
//     values,
//  2. the PRIORITY frames: whether the client reprioritizes streams, and how,
//  3. the request pseudo-header order (:method, :path, :authority, :scheme).
//
// Go's net/http discards SETTINGS and PRIORITY entirely, and x/net/http2 hides
// them behind its server loop, so the frames are tapped off the raw connection
// before the HTTP/2 server consumes them.
//
// Fingerprint string format (the widely used "Akamai" ordering):
//
//	SETTINGS|PRIORITY|PSEUDO
//
// e.g. `1:65536,2:0,3:100,4:1048576,6:262144|0:1:0|:method,:path,:authority,:scheme`
//
// SETTINGS is `id:value` pairs in wire order; PRIORITY is `streamID:weight:flags`
// per rep-PRIORITY frame; PSEUDO is this request's pseudo-header order.

const (
	h2FrameSettings     = 0x4
	h2FramePriority     = 0x2
	h2FrameHeaders      = 0x1
	h2FrameContinuation = 0x9

	h2FlagHeadersEndHeaders = 0x4
	h2FlagHeadersPadded     = 0x8
	h2FlagHeadersPriority   = 0x20
	h2FlagHeadersEndStream  = 0x1

	// maxH2FrameBuffer bounds reassembly of a partially received frame; a
	// HEADERS frame can legitimately be large, but 1 MB is far beyond any
	// real request head.
	maxH2FrameBuffer = 1 << 20
	// maxH2PseudoOrders caps per-connection pseudo-order bookkeeping.
	maxH2PseudoOrders = 256
	// maxH2PriorityEntries caps PRIORITY-frame bookkeeping per connection.
	// The fingerprint is the wire order of the early frames; a peer that floods
	// PRIORITY must not grow the capture without bound.
	maxH2PriorityEntries = 4096
	// Per-connection caps for the other two dimensions. The SETTINGS frame
	// defines a handful of parameters; the pseudo-header order is a few names.
	// Without caps a single connection could pin hundreds of megabytes.
	maxH2SettingsEntries = 32
	maxH2PseudoEntries   = 16
)

// h2SettingsEntry is one SETTINGS id/value pair in wire order.
type h2SettingsEntry struct {
	ID    uint16
	Value uint32
}

// h2PriorityEntry is one rep-PRIORITY frame.
type h2PriorityEntry struct {
	StreamID uint32
	Weight   uint8
	Flags    uint8 // 0x1 = exclusive dependency
}

// h2Fingerprint is the per-request view of the connection fingerprint.
type h2Fingerprint struct {
	Raw               string   `json:"raw"`
	Settings          string   `json:"settings,omitempty"`
	Priority          string   `json:"priority,omitempty"`
	PseudoHeaderOrder []string `json:"pseudo_header_order,omitempty"`
	StreamID          uint32   `json:"stream_id,omitempty"`
}

// h2PseudoRecord is the pseudo-header order of one request, with the stream it
// arrived on (so the echo response can report stream_id).
type h2PseudoRecord struct {
	Order    []string
	StreamID uint32
}

// h2Capture is the per-connection recorder shared by every stream.
type h2Capture struct {
	mu            sync.Mutex
	settings      []h2SettingsEntry
	settingsIndex map[uint16]int
	priorities    []h2PriorityEntry
	pseudo        map[string]h2PseudoRecord // "method path" -> order + stream
	lastPseudo    h2PseudoRecord
	prefaceFrames int
}

func newH2Capture() *h2Capture {
	return &h2Capture{pseudo: map[string]h2PseudoRecord{}}
}

func (c *h2Capture) recordSettings(ids []uint16, values []uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.settingsIndex == nil {
		c.settingsIndex = map[uint16]int{}
	}
	for i, id := range ids {
		if i >= len(values) {
			break
		}
		// Later SETTINGS frames for the same id update the value; the wire
		// position of the first occurrence is what the fingerprint records.
		// The index makes this O(1): a peer can walk all 65536 ids across many
		// frames, and a linear scan then turned one long SETTINGS frame into
		// seconds of CPU.
		if j, ok := c.settingsIndex[id]; ok {
			c.settings[j].Value = values[i]
			continue
		}
		// A real SETTINGS frame names the handful of parameters it changes;
		// keeping a bounded number keeps per-connection memory flat even if a
		// peer enumerates every id.
		if len(c.settings) >= maxH2SettingsEntries {
			continue
		}
		c.settingsIndex[id] = len(c.settings)
		c.settings = append(c.settings, h2SettingsEntry{ID: id, Value: values[i]})
	}
}

func (c *h2Capture) recordPriority(p h2PriorityEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A client can send PRIORITY frames indefinitely; keep only the first
	// maxH2PriorityEntries (the fingerprint is the wire order of the first few
	// anyway). Without the cap one connection could append unbounded entries.
	if len(c.priorities) >= maxH2PriorityEntries {
		return
	}
	c.priorities = append(c.priorities, p)
}

func (c *h2Capture) recordPseudo(key string, order []string, streamID uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A pseudo-header block names a handful of fields. A peer can repeat one
	// name thousands of times inside a single legal block (a 900 KB block of
	// one-byte indexed entries produced 900k entries), and every entry was
	// retained for the connection's lifetime — one connection could pin
	// hundreds of megabytes. Record only the order of the first few names.
	if len(order) > maxH2PseudoEntries {
		order = order[:maxH2PseudoEntries]
	}
	rec := h2PseudoRecord{Order: order, StreamID: streamID}
	if len(c.pseudo) < maxH2PseudoOrders {
		c.pseudo[key] = rec
	}
	c.lastPseudo = rec
}

func (c *h2Capture) bumpFrames() {
	c.mu.Lock()
	c.prefaceFrames++
	c.mu.Unlock()
}

func (c *h2Capture) settingsString() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	parts := make([]string, len(c.settings))
	for i, s := range c.settings {
		parts[i] = fmt.Sprintf("%d:%d", s.ID, s.Value)
	}
	return strings.Join(parts, ",")
}

func (c *h2Capture) priorityString() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	parts := make([]string, len(c.priorities))
	for i, p := range c.priorities {
		parts[i] = fmt.Sprintf("%d:%d:%d", p.StreamID, p.Weight, p.Flags)
	}
	return strings.Join(parts, ",")
}

func (c *h2Capture) pseudoFor(method, path string) h2PseudoRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	clip := func(rec h2PseudoRecord) h2PseudoRecord {
		if len(rec.Order) > maxH2PseudoEntries {
			rec.Order = rec.Order[:maxH2PseudoEntries]
		}
		return h2PseudoRecord{Order: append([]string(nil), rec.Order...), StreamID: rec.StreamID}
	}
	if rec, ok := c.pseudo[method+" "+path]; ok {
		return clip(rec)
	}
	return clip(c.lastPseudo)
}

func (c *h2Capture) fingerprint(method, path string) h2Fingerprint {
	s := c.settingsString()
	pr := c.priorityString()
	rec := c.pseudoFor(method, path)
	pseudo := rec.Order
	f := h2Fingerprint{Settings: s, Priority: pr, PseudoHeaderOrder: pseudo, StreamID: rec.StreamID}
	var parts []string
	if s != "" {
		parts = append(parts, s)
	}
	if pr != "" {
		parts = append(parts, pr)
	}
	parts = append(parts, strings.Join(pseudo, ","))
	f.Raw = strings.Join(parts, "|")
	return f
}

// h2CtxKey carries the *h2Capture to every request on the connection.
type h2CtxKey struct{}

func h2CaptureFromRequest(r *http.Request) *h2Capture {
	c, _ := r.Context().Value(h2CtxKey{}).(*h2Capture)
	return c
}

// h2SniffConn tees the client-to-server byte stream so frames can be recorded
// without disturbing the HTTP/2 server that reads the same bytes.
//
// The HTTP/2 connection preface (24 magic bytes) is skipped, then SETTINGS,
// PRIORITY, HEADERS and CONTINUATION frames are parsed in order. HPACK blocks
// are decoded with one decoder per connection, which is required because the
// HPACK dynamic table is connection state.
type h2SniffConn struct {
	net.Conn
	cap *h2Capture

	mu       sync.Mutex
	buf      []byte // partial frame bytes
	prefaced bool   // 24-byte client preface consumed
	hpack    *hpack.Decoder
	block    []byte // accumulated header block across CONTINUATION frames
	// blockOverflow is set once the in-progress header block exceeded the
	// buffer cap; further chunks for that block are dropped until END_HEADERS
	// resets the state. A peer must not be able to buffer unbounded bytes.
	blockOverflow bool
}

var h2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

func newH2SniffConn(c net.Conn, cap *h2Capture) *h2SniffConn {
	s := &h2SniffConn{Conn: c, cap: cap, hpack: hpack.NewDecoder(4096, nil)}
	return s
}

// Read returns the bytes untouched and feeds a copy to the frame parser.
func (s *h2SniffConn) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if n > 0 {
		s.feed(p[:n])
	}
	return n, err
}

func (s *h2SniffConn) feed(chunk []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf)+len(chunk) > maxH2FrameBuffer {
		// Garbage or a pathological peer; stop recording but keep serving.
		s.buf = nil
		return
	}
	s.buf = append(s.buf, chunk...)

	if !s.prefaced {
		if len(s.buf) < len(h2ClientPreface) {
			return
		}
		if string(s.buf[:len(h2ClientPreface)]) != string(h2ClientPreface) {
			// Not an HTTP/2 client; nothing to fingerprint.
			s.buf = nil
			s.prefaced = true
			return
		}
		s.buf = s.buf[len(h2ClientPreface):]
		s.prefaced = true
	}

	for {
		if len(s.buf) < 9 {
			return
		}
		length := int(s.buf[0])<<16 | int(s.buf[1])<<8 | int(s.buf[2])
		if length < 0 || length > maxH2FrameBuffer {
			s.buf = nil
			return
		}
		if len(s.buf) < 9+length {
			return
		}
		typ := s.buf[3]
		flags := s.buf[4]
		streamID := uint32(s.buf[5]&0x7f)<<24 | uint32(s.buf[6])<<16 | uint32(s.buf[7])<<8 | uint32(s.buf[8])
		payload := s.buf[9 : 9+length]
		s.buf = s.buf[9+length:]

		s.handleFrame(typ, flags, streamID, payload)
	}
}

func (s *h2SniffConn) handleFrame(typ byte, flags byte, streamID uint32, payload []byte) {
	s.cap.bumpFrames()
	switch typ {
	case h2FrameSettings:
		if streamID != 0 || len(payload)%6 != 0 {
			return
		}
		var ids []uint16
		var vals []uint32
		for i := 0; i+6 <= len(payload); i += 6 {
			ids = append(ids, uint16(payload[i])<<8|uint16(payload[i+1]))
			vals = append(vals, uint32(payload[i+2])<<24|uint32(payload[i+3])<<16|uint32(payload[i+4])<<8|uint32(payload[i+5]))
		}
		s.cap.recordSettings(ids, vals)

	case h2FramePriority:
		if streamID == 0 || len(payload) != 5 {
			return
		}
		flags := byte(0)
		if payload[0]&0x80 != 0 {
			flags = 1
		}
		s.cap.recordPriority(h2PriorityEntry{
			StreamID: streamID,
			Weight:   payload[4],
			Flags:    flags,
		})

	case h2FrameHeaders:
		block := payload
		if flags&h2FlagHeadersPadded != 0 {
			if len(block) < 1 {
				return
			}
			pad := int(block[0])
			block = block[1:]
			if pad > len(block) {
				return
			}
			block = block[:len(block)-pad]
		}
		if flags&h2FlagHeadersPriority != 0 {
			pflags := byte(0)
			if len(block) >= 4 && block[0]&0x80 != 0 {
				pflags = 1
			}
			if len(block) < 5 {
				return
			}
			s.cap.recordPriority(h2PriorityEntry{
				StreamID: streamID,
				Weight:   block[4],
				Flags:    pflags,
			})
			block = block[5:]
		}
		if len(block) > 0 {
			s.appendHeaderBlock(block)
		}
		if flags&h2FlagHeadersEndHeaders != 0 {
			s.finishHeaderBlock(streamID)
		}

	case h2FrameContinuation:
		if len(payload) > 0 {
			s.appendHeaderBlock(payload)
		}
		if flags&h2FlagHeadersEndHeaders != 0 {
			s.finishHeaderBlock(streamID)
		}
	}
}

// appendHeaderBlock adds a chunk to the in-progress header block, refusing to
// let it grow past maxH2FrameBuffer. A peer that sends CONTINUATION frames
// without ever setting END_HEADERS could otherwise buffer unlimited bytes on
// one connection (verified: 4 MB grew past the cap). When the cap is hit the
// block is dropped and header parsing is suppressed until END_HEADERS arrives,
// so recording degrades to a missed fingerprint rather than unbounded memory.
func (s *h2SniffConn) appendHeaderBlock(chunk []byte) {
	if s.blockOverflow {
		return
	}
	if len(s.block)+len(chunk) > maxH2FrameBuffer {
		s.block = nil
		s.blockOverflow = true
		return
	}
	s.block = append(s.block, chunk...)
}

// finishHeaderBlock decodes one complete header block and records the
// pseudo-header order plus the "method path" key used to attach it to a
// request later.
func (s *h2SniffConn) finishHeaderBlock(streamID uint32) {
	block := s.block
	s.block = nil
	overflow := s.blockOverflow
	s.blockOverflow = false
	if overflow || len(block) == 0 {
		// An oversized block was discarded; decoding it would be pointless (and
		// the remaining fragments were dropped). Resume cleanly on the next block.
		return
	}
	var order []string
	var method, path string
	dec := s.hpack
	dec.SetEmitFunc(func(f hpack.HeaderField) {
		switch f.Name {
		case ":method":
			method = f.Value
			order = append(order, ":method")
		case ":path":
			path = f.Value
			order = append(order, ":path")
		case ":authority":
			order = append(order, ":authority")
		case ":scheme":
			order = append(order, ":scheme")
		case ":status", ":protocol":
			order = append(order, f.Name)
		}
	})
	if _, err := dec.Write(block); err != nil {
		return
	}
	// Reset the emit callback so a later block does not append to this one.
	dec.SetEmitFunc(nil)
	if len(order) == 0 {
		return
	}
	s.cap.recordPseudo(method+" "+path, order, streamID)
}

// h2ConnHook returns the http.Server.TLSNextProto handler for "h2". It is
// invoked once per connection that negotiated h2: the capture is per
// connection (one client, one SETTINGS/priority set), the sniffer taps the
// byte stream, and x/net/http2 serves the requests. The handler passed in is
// the same mux as HTTP/1.x, so auth/middleware/echo are unchanged.
func h2ConnHook() func(*http.Server, *tls.Conn, http.Handler) {
	return func(hs *http.Server, tlsConn *tls.Conn, handler http.Handler) {
		cap := newH2Capture()
		ctx := context.WithValue(context.Background(), h2CtxKey{}, cap)
		ctx = context.WithValue(ctx, echoCtxKey{}, tlsConn.NetConn())

		sniff := newH2SniffConn(tlsConn, cap)
		srv := &http2.Server{}
		opts := &http2.ServeConnOpts{
			Context:    ctx,
			Handler:    handler,
			BaseConfig: hs,
		}
		srv.ServeConn(sniff, opts)
	}
}

// ensure io is referenced for the ConnReader-like contract above.
var _ io.Reader = (*h2SniffConn)(nil)

// h2SniffEnabled reports whether the operator wants HTTP/2 handled locally.
// Disabling it falls back to HTTP/1.1-only ALPN.
func h2SniffEnabled() bool { return GetConfig("enable_http2") != "false" }

// parseUint32OrZero is a small helper for tests and settings rendering.
func parseUint32OrZero(s string) uint32 {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}
