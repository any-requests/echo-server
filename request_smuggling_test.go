package main

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A request carrying both Content-Length and Transfer-Encoding is the classic
// smuggling shape. Go's net/http resolves it the RFC 7230 way: the
// Transfer-Encoding wins and Content-Length is discarded (the handler sees
// cl == -1). A front proxy must behave the same, so this records the
// behaviour this build depends on rather than asserting a 400 the server does
// not send: if a future dependency upgrade started accepting both, the two
// layers could disagree about where a request ends.
func TestProductionServerResolvesCLPlusTEByTransferEncoding(t *testing.T) {
	type seen struct {
		te []string
		cl int64
	}
	got := make(chan seen, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		got <- seen{te: append([]string(nil), r.TransferEncoding...), cl: r.ContentLength}
	})
	// The same fields main.go sets on its http.Server.
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw := "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if line, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatalf("no response line: %v", err)
	} else if !strings.Contains(line, "200") {
		t.Fatalf("CL+TE answered %q", strings.TrimSpace(line))
	}

	select {
	case s := <-got:
		if len(s.te) == 0 || s.te[0] != "chunked" {
			t.Fatalf("Transfer-Encoding was not honoured: %v", s.te)
		}
		if s.cl != -1 {
			t.Fatalf("Content-Length was not discarded (cl=%d); both headers must not be used", s.cl)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the request never reached the handler")
	}
}

// A request without the required Host header must be refused by the server
// itself, before any handler sees it.
func TestProductionServerRefusesMissingHost(t *testing.T) {
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	if !strings.Contains(line, "400") {
		t.Fatalf("missing Host answered %q, want 400", strings.TrimSpace(line))
	}
}
