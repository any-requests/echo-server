package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// JA4H: the HTTP-client companion to JA4 (FoxIO spec). It fingerprints the
// HTTP layer — method, version, cookie/referer presence, the header name set,
// the Accept-Language, and the cookie field/value sets — and thereby separates
// clients that share a TLS stack. python-requests and curl, for example, can
// hand out the same JA4 when they negotiate the same ALPN, but their header
// sets and cookie handling differ, so their JA4H never does.
//
// Layout: <method><version><cookie><referer><2-digit header count><language>
//         _<12-hex header names>_<12-hex cookie fields>_<12-hex cookie values>
//
// Deviations from the reference implementation, both forced by Go's
// http.Server (the wire is already consumed and re-parsed by net/http):
//
//   - Header *order* is not recoverable (http.Header is a map), so the header
//     name list is sorted before hashing. The reference hashes wire order.
//   - Cookie field names are sorted (the reference does this too), and the
//     value hash uses "name=value" pairs sorted the same way.
//
// Everything else follows the spec: 2-char lowercased method, 2-digit
// version, c/n for cookie and r/n for referer, 2-digit header count, 4-char
// language (dash-stripped, comma-cut, zero padded), and the empty-set markers
// "000000000000".

// ja4hFingerprint computes the JA4H string for a request. Returns "" when the
// request does not carry enough to fingerprint (never for a real HTTP request
// on this server).
func ja4hFingerprint(r *http.Request) string {
	if r == nil {
		return ""
	}
	return ja4hFromParts(r.Method, r.Proto, r.Header)
}

func ja4hFromParts(method, proto string, h http.Header) string {
	m := ja4hMethod(method)
	cookieFlag := "n"
	if len(h.Values("Cookie")) > 0 {
		cookieFlag = "c"
	}
	refererFlag := "n"
	if len(h.Values("Referer")) > 0 {
		refererFlag = "r"
	}

	// Header names: canonicalized by net/http, lowercased here; Cookie and
	// Referer are excluded (they have their own fields).
	names := make([]string, 0, len(h))
	for k := range h {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "referer" {
			continue
		}
		if lk == "" || strings.HasPrefix(lk, ":") {
			continue
		}
		names = append(names, lk)
	}
	sort.Strings(names)
	if len(names) > 99 {
		names = names[:99]
	}

	lang := "0000"
	if vals := h.Values("Accept-Language"); len(vals) > 0 {
		lang = ja4hLanguage(vals[0])
	}

	headerHash := ja4hHash12(strings.Join(names, ","))
	fieldHash, valueHash := ja4hCookies(h)

	return m + ja4hVersion(proto) + cookieFlag + refererFlag +
		twoDigits(len(names)) + lang + "_" + headerHash + "_" + fieldHash + "_" + valueHash
}

// ja4hMethodCodes is the method → two-character code table from the FoxIO
// reference implementation (wireshark/source/packet-ja4.c). Taking the first
// two letters of the method is wrong for the WebDAV / WebSocket methods:
// MKCOL is "ml" (not "mk"), PROPFIND "pf" (not "pr"), PROPPATCH "pp", COPY
// "cy", M-SEARCH "ms", CONNECT "co", UNLINK "ui", UNLOCK "uo".
var ja4hMethodCodes = map[string]string{
	"ACL": "ac", "BASELINE-CONTROL": "ba", "BIND": "bi", "CHECKIN": "cn",
	"CHECKOUT": "ct", "CONNECT": "co", "COPY": "cy", "DELETE": "de",
	"GET": "ge", "HEAD": "he", "LABEL": "la", "LINK": "li", "LOCK": "lo",
	"MERGE": "me", "MKACTIVITY": "ma", "MKCALENDAR": "mc", "MKCOL": "ml",
	"MKREDIRECTREF": "mr", "MKWORKSPACE": "mw", "MOVE": "mo", "M-SEARCH": "ms",
	"NOTIFY": "no", "OPTIONS": "op", "PATCH": "pa", "POST": "po",
	"PRI": "pr", "PROPFIND": "pf", "PROPPATCH": "pp", "PURGE": "pr",
	"PUT": "pu", "REBIND": "rb", "REPORT": "rp", "SEARCH": "se",
	"SUBSCRIBE": "su", "TRACE": "tr", "UNBIND": "ub", "UNCHECKOUT": "uc",
	"UNLINK": "ui", "UNLOCK": "uo", "UNSUBSCRIBE": "un", "UPDATE": "up",
	"UPDATEREDIRECTREF": "ur", "VERSION-CONTROL": "ve",
}

// ja4hMethod returns the spec's two-character method code. An unknown method
// is "00", matching the reference implementation's fallback.
func ja4hMethod(method string) string {
	if code, ok := ja4hMethodCodes[strings.ToUpper(strings.TrimSpace(method))]; ok {
		return code
	}
	return "00"
}

// ja4hVersion maps an HTTP proto to the spec's two digits.
func ja4hVersion(proto string) string {
	switch strings.ToUpper(strings.TrimSpace(proto)) {
	case "HTTP/1.1":
		return "11"
	case "HTTP/1.0":
		return "10"
	case "HTTP/2.0", "HTTP/2":
		return "20"
	case "HTTP/3.0", "HTTP/3":
		return "30"
	}
	// "HTTP/x.y" generic
	if i := strings.LastIndex(proto, "/"); i >= 0 {
		v := strings.ReplaceAll(proto[i+1:], ".", "")
		if len(v) == 2 {
			if _, err := strconv.Atoi(v); err == nil {
				return v
			}
		}
	}
	return "11"
}

// ja4hLanguage keeps 4 characters of the first language tag. Dashes and
// whitespace are dropped; an alphabetic character is lowercased, and any
// other character (a digit, "_", ":") is written as its two lowercase hex
// bytes — the rule the reference decoder uses ("en-US" → "enus", a tag with
// a digit still produces 4 predictable characters). The result is truncated
// or zero-padded to exactly 4.
func ja4hLanguage(v string) string {
	var sb strings.Builder
	for _, r := range v {
		if sb.Len() >= 4 {
			break
		}
		if r == ',' || r == ';' {
			break
		}
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			sb.WriteByte(byte(r | 0x20))
			continue
		}
		// Non-alpha: two hex digits of the byte's high and low nibbles.
		b := byte(r)
		sb.WriteByte(hexNibble[b>>4])
		sb.WriteByte(hexNibble[b&0xF])
	}
	lang := sb.String()
	if len(lang) > 4 {
		lang = lang[:4]
	}
	return lang + strings.Repeat("0", 4-len(lang))
}

const hexNibble = "0123456789abcdef"

// ja4hCookies hashes the cookie field names and the name=value pairs. Both are
// sorted by name; pairs missing '=' keep an empty value.
func ja4hCookies(h http.Header) (fields, values string) {
	type kv struct{ name, pair string }
	var pairs []kv
	for _, line := range h.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name := part
			if i := strings.IndexByte(part, '='); i >= 0 {
				name = part[:i]
			}
			pairs = append(pairs, kv{name: strings.TrimSpace(name), pair: part})
		}
	}
	if len(pairs) == 0 {
		return zeroHash(), zeroHash()
	}
	sort.SliceStable(pairs, func(i, j int) bool { return pairs[i].name < pairs[j].name })
	names := make([]string, len(pairs))
	pvals := make([]string, len(pairs))
	for i, p := range pairs {
		names[i] = p.name
		pvals[i] = p.pair
	}
	return ja4hHash12(strings.Join(names, ",")), ja4hHash12(strings.Join(pvals, ","))
}

// zeroHash is the JA4H marker for an empty set (spec: twelve zeros).
func zeroHash() string { return "000000000000" }

// ja4hHash12 is sha12 without hello_parse.go's empty-string special case: the
// spec always hashes the literal string, and a header name list is never empty
// for a real request.
func ja4hHash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
