package main

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// The frame-level parser has tests; these cover the connection-level plumbing
// the server actually uses: Read tees the byte stream without changing it, a
// non-HTTP/2 client is not mistaken for one, a pathological peer cannot grow
// the buffer without bound, and h2ConnHook serves a real request with the
// capture attached.

func TestH2SniffConnReadPassesBytesThroughAndRecords(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	cap := newH2Capture()
	sc := newH2SniffConn(server, cap)

	settings := frame(h2FrameSettings, 0, 0, []byte{0x00, 0x03, 0x00, 0x00, 0x00, 0x64})
	stream := append(append([]byte{}, h2ClientPreface...), settings...)

	go func() {
		_, _ = client.Write(stream)
	}()
	buf := make([]byte, len(stream))
	if _, err := io.ReadFull(sc, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	// The reader must see exactly what the client sent: the sniffer only tees.
	if string(buf) != string(stream) {
		t.Fatalf("Read altered the stream")
	}
	if got := cap.fingerprint("GET", "/").Settings; !strings.Contains(got, "3:100") {
		t.Fatalf("settings not recorded through Read: %q", got)
	}
}

func TestH2SniffConnIgnoresNonH2Clients(t *testing.T) {
	cap := newH2Capture()
	sc := newH2SniffConn(nil, cap)
	// An HTTP/1.1 request that happens to start with bytes longer than the
	// preface must not be parsed as frames.
	sc.feed([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	if fp := cap.fingerprint("GET", "/"); fp.Settings != "" || fp.Priority != "" {
		t.Fatalf("HTTP/1.1 bytes were framed as HTTP/2: %+v", fp)
	}
}

func TestH2SniffConnDropsRunawayBuffer(t *testing.T) {
	cap := newH2Capture()
	sc := newH2SniffConn(nil, cap)
	// Past maxH2FrameBuffer the sniffer stops recording but must not panic,
	// allocate unbounded memory or corrupt the capture.
	sc.feed(append(append([]byte{}, h2ClientPreface...), make([]byte, maxH2FrameBuffer)...))
	sc.feed(make([]byte, maxH2FrameBuffer))
	if fp := cap.fingerprint("GET", "/"); fp.Settings != "" {
		t.Fatalf("garbage was recorded as a fingerprint: %+v", fp)
	}
}

// A connection may send CONTINUATION frames that never close a header block,
// or a stream of PRIORITY frames. The sniffer is a passive recorder on the
// server's connection path, so both must stay bounded: a peer must not be able
// to make the server buffer unlimited bytes (or append unlimited priority
// entries) just by opening one HTTP/2 connection. Verified live: before the
// cap, CONTINUATION frames accumulated in s.block without limit.
func TestH2SniffConnBoundsContinuationAndPairedFrames(t *testing.T) {
	cap := newH2Capture()
	sc := newH2SniffConn(nil, cap)
	// Feed a large header block across CONTINUATION frames, END_HEADERS never
	// set. Each frame is below the per-frame buffer cap.
	const payloadPerFrame = 64 << 10
	cont := frame(h2FrameContinuation, 0, 1, make([]byte, payloadPerFrame))
	// Preface first, then many CONTINUATION frames.
	sc.feed(append([]byte{}, h2ClientPreface...))
	for i := 0; i < 64; i++ { // ~4 MB total, well past any reasonable cap
		sc.feed(cont)
	}
	sc.mu.Lock()
	blockLen := len(sc.block)
	sc.mu.Unlock()
	if blockLen > maxH2FrameBuffer {
		t.Fatalf("CONTINUATION block grew unbounded: %d bytes (cap %d)", blockLen, maxH2FrameBuffer)
	}

	// Many PRIORITY frames must not append unbounded entries either.
	pri := frame(h2FramePriority, 0, 1, []byte{0, 0, 0, 0, 16})
	sc.feed(append([]byte{}, h2ClientPreface...))
	for i := 0; i < 100000; i++ {
		sc.feed(pri)
	}
	cap.mu.Lock()
	prioLen := len(cap.priorities)
	cap.mu.Unlock()
	if prioLen > 4096 {
		t.Fatalf("priority entries grew unbounded: %d (cap 4096)", prioLen)
	}
}

func TestH2CaptureFromRequestAndSniffEnabled(t *testing.T) {
	// A request without the context value yields nil, and h2SniffEnabled
	// follows enable_http2 (empty means on).
	if got := h2CaptureFromRequest(&http.Request{}); got != nil {
		t.Fatalf("expected nil capture for a plain request, got %+v", got)
	}
	setConfigForTest(t, "enable_http2", "")
	if !h2SniffEnabled() {
		t.Fatal("HTTP/2 should be served by default")
	}
	setConfigForTest(t, "enable_http2", "false")
	if h2SniffEnabled() {
		t.Fatal("enable_http2=false must disable the sniffer")
	}
	if v := parseUint32OrZero("4294967295"); v != 4294967295 {
		t.Fatalf("max uint32 = %d", v)
	}
	if v := parseUint32OrZero("not-a-number"); v != 0 {
		t.Fatalf("garbage = %d, want 0", v)
	}
}

// h2ConnHook is the TLSNextProto handler. Drive one real HTTP/2 connection
// through it and confirm a request arrives with the per-connection capture in
// its context and that a fingerprinted client is recognised.
func TestH2ConnHookServesRequestWithCapture(t *testing.T) {
	certPEM, key, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	keyPEM := pemEncodeRSAKey(t, key)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}

	seen := make(chan *h2Capture, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		seen <- h2CaptureFromRequest(r)
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux}
	next := h2ConnHook()
	srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){"h2": next}
	srv.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, srv.TLSConfig)
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + ln.Addr().String() + "/echo")
	if err != nil {
		t.Fatalf("h2 request: %v", err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("protocol = %s, want HTTP/2", resp.Proto)
	}

	select {
	case cap := <-seen:
		if cap == nil {
			t.Fatal("request carried no *h2Capture: the hook did not reach the handler")
		}
		if fp := cap.fingerprint("GET", "/echo"); fp.Settings == "" {
			t.Fatalf("the client's SETTINGS were not captured: %+v", fp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler never ran")
	}
}

func pemEncodeRSAKey(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}
