//go:build server

// Component 1: Anti-Bot Detection Server
//
// This server listens on :8443 over HTTPS and inspects two independent layers
// of every incoming request:
//
//  1. The cryptographic layer  -> the raw TLS ClientHello, from which we derive
//     a simplified JA4 fingerprint (TLS version, cipher suites, and the ordered
//     list of extensions).
//  2. The application layer     -> the HTTP headers (User-Agent, Accept-Language,
//     Sec-Ch-Ua).
//
// The "Correlation Engine" then looks for a REPUTATION DISCREPANCY: a request
// whose HTTP headers claim to be a modern browser (e.g. Chrome on Windows) but
// whose TLS fingerprint is that of a raw automation stack (Go's crypto/tls,
// Python, etc.). Real browsers emit GREASE values (RFC 8701) inside their
// ClientHello and carry a large, characteristic extension set; the Go and
// Python standard libraries do not. When the two layers disagree, the request
// is rejected with HTTP 403 and the reason is logged.
//
// The trick that makes this work is that Go's standard crypto/tls server does
// not expose the raw ClientHello (extension order, GREASE, etc.). We therefore
// wrap the net.Listener, transparently "peek" the first TLS record on each new
// connection, parse the ClientHello ourselves, and then replay those bytes into
// the real TLS handshake so nothing downstream is disturbed.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// ---------------------------------------------------------------------------
// Fingerprint model
// ---------------------------------------------------------------------------

// Fingerprint holds everything we extract from a single ClientHello.
type Fingerprint struct {
	LegacyVersion uint16   // legacy_version field of the ClientHello
	MaxVersion    uint16   // negotiated max, taken from supported_versions if present
	CipherSuites  []uint16 // cipher suites, in the order the client sent them
	Extensions    []uint16 // extension types, in the order the client sent them
	SigAlgs       []uint16 // signature_algorithms extension contents
	ALPN          []string // application_layer_protocol_negotiation contents
	HasSNI        bool     // server_name extension present
	HasGREASE     bool     // any GREASE value seen in ciphers or extensions
	JA4           string   // human-readable simplified JA4 string
}

// grease reports whether v is a GREASE placeholder value (RFC 8701).
// GREASE values have the form 0xNaNa where the high and low bytes are equal
// and the low nibble is 0xa (e.g. 0x0a0a, 0x1a1a ... 0xfafa).
func grease(v uint16) bool {
	return byte(v>>8) == byte(v&0xff) && (v&0x0f) == 0x0a
}

// versionString maps a TLS version constant to the JA4 two-digit token.
func versionToken(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "13"
	case tls.VersionTLS12:
		return "12"
	case tls.VersionTLS11:
		return "11"
	case tls.VersionTLS10:
		return "10"
	default:
		return "00"
	}
}

// computeJA4 builds a simplified, JA4-inspired fingerprint string.
//
// Real JA4 is defined as ja4 = <a>_<b>_<c> where:
//   a = protocol + tls_version + sni + nr_ciphers + nr_extensions + alpn
//   b = sha256(sorted cipher suites), truncated to 12 hex chars
//   c = sha256(sorted extensions + signature algorithms), truncated to 12 hex
//
// We reproduce that shape here (GREASE values are excluded before counting and
// hashing, exactly as the JA4 spec requires).
func (f *Fingerprint) computeJA4() string {
	ciphers := filterGREASE(f.CipherSuites)
	exts := filterGREASE(f.Extensions)

	sniField := "i" // "i" = no SNI (IP), "d" = SNI present (domain)
	if f.HasSNI {
		sniField = "d"
	}

	alpnField := "00"
	if len(f.ALPN) > 0 && len(f.ALPN[0]) > 0 {
		first := f.ALPN[0]
		alpnField = string(first[0]) + string(first[len(first)-1])
	}

	ver := f.MaxVersion
	if ver == 0 {
		ver = f.LegacyVersion
	}

	a := fmt.Sprintf("t%s%s%02d%02d%s",
		versionToken(ver), sniField, len(ciphers), len(exts), alpnField)

	b := hashSortedUint16(ciphers)

	// c hashes extensions + signature algorithms, per the JA4 definition.
	cInput := append(append([]uint16{}, exts...), filterGREASE(f.SigAlgs)...)
	c := hashSortedUint16(cInput)

	return fmt.Sprintf("%s_%s_%s", a, b, c)
}

// filterGREASE returns a copy of in with all GREASE values removed.
func filterGREASE(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !grease(v) {
			out = append(out, v)
		}
	}
	return out
}

// hashSortedUint16 sorts the values, renders them as a comma-separated hex list
// and returns the first 12 chars of its SHA-256, mirroring the JA4 hash step.
func hashSortedUint16(in []uint16) string {
	vals := append([]uint16{}, in...)
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:])[:12]
}

// ---------------------------------------------------------------------------
// ClientHello parsing + connection peeking
// ---------------------------------------------------------------------------

// fpStore maps a connection's remote address to the fingerprint we parsed for
// it, so the HTTP handler can look it up later by r.RemoteAddr.
type fpStore struct {
	mu sync.Mutex
	m  map[string]*Fingerprint
}

func newFPStore() *fpStore { return &fpStore{m: make(map[string]*Fingerprint)} }

func (s *fpStore) set(addr string, f *Fingerprint) {
	s.mu.Lock()
	s.m[addr] = f
	s.mu.Unlock()
}

func (s *fpStore) get(addr string) *Fingerprint {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[addr]
}

func (s *fpStore) delete(addr string) {
	s.mu.Lock()
	delete(s.m, addr)
	s.mu.Unlock()
}

// prefixConn is a net.Conn whose Read first drains a buffer of already-consumed
// bytes (the peeked ClientHello) before falling through to the real socket.
// This lets us inspect the handshake without breaking it.
type prefixConn struct {
	net.Conn
	prefix io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.prefix.Read(p) }

// fpListener wraps a net.Listener. On every Accept it peeks the ClientHello,
// records the fingerprint, and returns a prefixConn that replays the peeked
// bytes into the standard TLS server.
type fpListener struct {
	net.Listener
	store *fpStore
}

func (l *fpListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	// Peek the first TLS record with a short deadline so a silent client
	// cannot hang the accept loop.
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	raw, fp, perr := peekClientHello(c)
	_ = c.SetReadDeadline(time.Time{}) // clear the deadline for the real handshake

	if perr == nil && fp != nil {
		fp.JA4 = fp.computeJA4()
		l.store.set(c.RemoteAddr().String(), fp)
	} else if perr != nil {
		log.Printf("[peek] could not parse ClientHello from %s: %v", c.RemoteAddr(), perr)
	}

	// Replay the peeked bytes, then the rest of the stream.
	return &prefixConn{
		Conn:   c,
		prefix: io.MultiReader(bytes.NewReader(raw), c),
	}, nil
}

// peekClientHello reads exactly one TLS handshake record from conn, returns the
// raw bytes read (so they can be replayed) and the parsed Fingerprint.
func peekClientHello(conn net.Conn) ([]byte, *Fingerprint, error) {
	// TLS record header: type(1) + version(2) + length(2).
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, nil, fmt.Errorf("reading record header: %w", err)
	}
	if header[0] != 0x16 { // 0x16 = handshake
		return header, nil, fmt.Errorf("first record is not a handshake (type=0x%02x)", header[0])
	}
	recLen := int(header[3])<<8 | int(header[4])
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return header, nil, fmt.Errorf("reading record body: %w", err)
	}

	raw := append(append([]byte{}, header...), body...)
	fp, err := parseClientHello(body)
	return raw, fp, err
}

// parseClientHello parses the handshake body of a TLS ClientHello.
// Layout: handshake_type(1) length(3) client_version(2) random(32)
//         session_id(1+n) cipher_suites(2+n) compression(1+n) extensions(2+n)
func parseClientHello(b []byte) (*Fingerprint, error) {
	r := newByteReader(b)

	hsType, ok := r.u8()
	if !ok || hsType != 0x01 { // 0x01 = ClientHello
		return nil, fmt.Errorf("not a ClientHello (type=0x%02x)", hsType)
	}
	if _, ok := r.skip(3); !ok { // handshake length
		return nil, fmt.Errorf("truncated handshake length")
	}

	fp := &Fingerprint{}

	ver, ok := r.u16()
	if !ok {
		return nil, fmt.Errorf("truncated client_version")
	}
	fp.LegacyVersion = ver

	if _, ok := r.skip(32); !ok { // random
		return nil, fmt.Errorf("truncated random")
	}

	// session_id
	sidLen, ok := r.u8()
	if !ok {
		return nil, fmt.Errorf("truncated session_id length")
	}
	if _, ok := r.skip(int(sidLen)); !ok {
		return nil, fmt.Errorf("truncated session_id")
	}

	// cipher_suites
	csLen, ok := r.u16()
	if !ok {
		return nil, fmt.Errorf("truncated cipher_suites length")
	}
	csBytes, ok := r.take(int(csLen))
	if !ok {
		return nil, fmt.Errorf("truncated cipher_suites")
	}
	for i := 0; i+1 < len(csBytes); i += 2 {
		v := uint16(csBytes[i])<<8 | uint16(csBytes[i+1])
		fp.CipherSuites = append(fp.CipherSuites, v)
		if grease(v) {
			fp.HasGREASE = true
		}
	}

	// compression_methods
	compLen, ok := r.u8()
	if !ok {
		return nil, fmt.Errorf("truncated compression length")
	}
	if _, ok := r.skip(int(compLen)); !ok {
		return nil, fmt.Errorf("truncated compression methods")
	}

	// extensions (optional in very old clients)
	extTotal, ok := r.u16()
	if !ok {
		return fp, nil // no extensions block; still a valid (ancient) hello
	}
	extBytes, ok := r.take(int(extTotal))
	if !ok {
		return nil, fmt.Errorf("truncated extensions block")
	}
	parseExtensions(extBytes, fp)

	return fp, nil
}

// parseExtensions walks the extensions block, recording each extension type in
// order and pulling out the details we care about.
func parseExtensions(b []byte, fp *Fingerprint) {
	r := newByteReader(b)
	for {
		extType, ok := r.u16()
		if !ok {
			return
		}
		extLen, ok := r.u16()
		if !ok {
			return
		}
		data, ok := r.take(int(extLen))
		if !ok {
			return
		}

		fp.Extensions = append(fp.Extensions, extType)
		if grease(extType) {
			fp.HasGREASE = true
		}

		switch extType {
		case 0x0000: // server_name
			fp.HasSNI = true
		case 0x000d: // signature_algorithms
			er := newByteReader(data)
			if listLen, ok := er.u16(); ok {
				if listBytes, ok := er.take(int(listLen)); ok {
					for i := 0; i+1 < len(listBytes); i += 2 {
						fp.SigAlgs = append(fp.SigAlgs,
							uint16(listBytes[i])<<8|uint16(listBytes[i+1]))
					}
				}
			}
		case 0x0010: // ALPN
			er := newByteReader(data)
			if _, ok := er.u16(); ok { // ALPN protocol list length
				for {
					l, ok := er.u8()
					if !ok || l == 0 {
						break
					}
					p, ok := er.take(int(l))
					if !ok {
						break
					}
					fp.ALPN = append(fp.ALPN, string(p))
				}
			}
		case 0x002b: // supported_versions
			er := newByteReader(data)
			if listLen, ok := er.u8(); ok {
				if listBytes, ok := er.take(int(listLen)); ok {
					best := uint16(0)
					for i := 0; i+1 < len(listBytes); i += 2 {
						v := uint16(listBytes[i])<<8 | uint16(listBytes[i+1])
						if grease(v) {
							fp.HasGREASE = true
							continue
						}
						if v > best {
							best = v
						}
					}
					fp.MaxVersion = best
				}
			}
		}
	}
}

// byteReader is a tiny bounds-checked cursor over a byte slice.
type byteReader struct {
	b   []byte
	pos int
}

func newByteReader(b []byte) *byteReader { return &byteReader{b: b} }

func (r *byteReader) u8() (uint8, bool) {
	if r.pos+1 > len(r.b) {
		return 0, false
	}
	v := r.b[r.pos]
	r.pos++
	return v, true
}

func (r *byteReader) u16() (uint16, bool) {
	if r.pos+2 > len(r.b) {
		return 0, false
	}
	v := uint16(r.b[r.pos])<<8 | uint16(r.b[r.pos+1])
	r.pos += 2
	return v, true
}

func (r *byteReader) take(n int) ([]byte, bool) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, false
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v, true
}

func (r *byteReader) skip(n int) (int, bool) {
	if n < 0 || r.pos+n > len(r.b) {
		return 0, false
	}
	r.pos += n
	return n, true
}

// ---------------------------------------------------------------------------
// Correlation Engine
// ---------------------------------------------------------------------------

// verdict is the outcome of the correlation engine for one request.
type verdict struct {
	Blocked bool
	Reason  string
}

// claimsChromium reports whether the User-Agent advertises a Chromium-family
// browser (Chrome / Edge / Chromium). These are the browsers that also send
// Sec-CH-UA client hints.
func claimsChromium(ua string) bool {
	ua = strings.ToLower(ua)
	if !strings.Contains(ua, "mozilla/5.0") {
		return false
	}
	return strings.Contains(ua, "chrome/") ||
		strings.Contains(ua, "edg/") ||
		strings.Contains(ua, "chromium/")
}

// claimsSafari reports whether the User-Agent advertises genuine Apple Safari
// (WebKit). Note that Chromium UAs also contain the "safari" token, so we must
// explicitly exclude them; a real Safari UA has "version/" and no "chrome".
func claimsSafari(ua string) bool {
	ua = strings.ToLower(ua)
	if !strings.Contains(ua, "mozilla/5.0") {
		return false
	}
	return strings.Contains(ua, "safari") &&
		strings.Contains(ua, "version/") &&
		!strings.Contains(ua, "chrome") &&
		!strings.Contains(ua, "chromium") &&
		!strings.Contains(ua, "edg/")
}

// claimsModernBrowser reports whether the UA advertises ANY modern browser we
// expect to carry a browser-grade (GREASE-bearing, TLS 1.3) fingerprint,
// whether Chromium-family or Safari.
func claimsModernBrowser(ua string) bool {
	return claimsChromium(ua) || claimsSafari(ua)
}

// correlate is the core "Reputation Discrepancy" logic. It compares the story
// told by the HTTP headers against the evidence in the TLS fingerprint.
func correlate(r *http.Request, fp *Fingerprint) verdict {
	ua := r.Header.Get("User-Agent")
	secChUa := r.Header.Get("Sec-Ch-Ua")

	// If we could not fingerprint the connection at all, fail closed.
	if fp == nil {
		return verdict{true, "no TLS fingerprint available for this connection"}
	}

	browserUA := claimsModernBrowser(ua)

	// Signal 1: a modern browser ALWAYS emits GREASE values in its ClientHello
	// (RFC 8701). Go's crypto/tls and Python's ssl module do not. A browser UA
	// with a GREASE-free ClientHello is the classic automation tell.
	if browserUA && !fp.HasGREASE {
		return verdict{true, fmt.Sprintf(
			"UA claims a modern browser (%q) but ClientHello has NO GREASE values "+
				"-> native standard-library TLS stack detected (JA4=%s)", ua, fp.JA4)}
	}

	// Signal 2: Chromium browsers advertise Sec-CH-UA client hints. A Chromium UA
	// that never sends any client-hint header, combined with a thin extension
	// set, is a strong bot indicator. This is gated to Chromium ONLY, because
	// Safari legitimately never sends Sec-CH-UA and must not be penalized for it.
	if claimsChromium(ua) && secChUa == "" && len(filterGREASE(fp.Extensions)) < 9 {
		return verdict{true, fmt.Sprintf(
			"UA claims Chrome but no Sec-CH-UA header and only %d TLS extensions "+
				"-> header/transport mismatch (JA4=%s)",
			len(filterGREASE(fp.Extensions)), fp.JA4)}
	}

	// Signal 3: a browser UA but a legacy-only ClientHello (no TLS 1.3 offered)
	// is inconsistent with any current Chrome build.
	if browserUA && fp.MaxVersion != 0 && fp.MaxVersion < tls.VersionTLS13 {
		return verdict{true, fmt.Sprintf(
			"UA claims a modern browser but ClientHello does not offer TLS 1.3 "+
				"(max=0x%04x) -> inconsistent transport (JA4=%s)",
			fp.MaxVersion, fp.JA4)}
	}

	return verdict{false, "TLS fingerprint is consistent with the declared User-Agent"}
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

func handler(store *fpStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fp := store.get(r.RemoteAddr)
		// The fingerprint is single-use per connection lookup; clean it up so
		// the map does not grow without bound during a long-running lab.
		defer store.delete(r.RemoteAddr)

		ua := r.Header.Get("User-Agent")
		v := correlate(r, fp)

		log.Printf("----------------------------------------------------------")
		log.Printf("[request ] %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		log.Printf("[headers ] User-Agent    : %s", ua)
		log.Printf("[headers ] Accept-Language: %s", r.Header.Get("Accept-Language"))
		log.Printf("[headers ] Sec-Ch-Ua     : %s", r.Header.Get("Sec-Ch-Ua"))
		if fp != nil {
			log.Printf("[tls     ] JA4           : %s", fp.JA4)
			log.Printf("[tls     ] MaxVersion    : 0x%04x  GREASE=%v  SNI=%v",
				fp.MaxVersion, fp.HasGREASE, fp.HasSNI)
			log.Printf("[tls     ] Ciphers=%d Extensions=%d ALPN=%v",
				len(fp.CipherSuites), len(fp.Extensions), fp.ALPN)
		} else {
			log.Printf("[tls     ] <no fingerprint captured>")
		}

		if v.Blocked {
			log.Printf("[VERDICT ] \033[31mBLOCKED (403)\033[0m -> %s", v.Reason)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "403 Forbidden\nReason: %s\n", v.Reason)
			return
		}

		log.Printf("[VERDICT ] \033[32mALLOWED (200)\033[0m -> %s", v.Reason)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "200 OK\nWelcome, verified browser.\nJA4: %s\n", fpJA4(fp))
	}
}

func fpJA4(fp *Fingerprint) string {
	if fp == nil {
		return "<none>"
	}
	return fp.JA4
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	const addr = ":8443"

	store := newFPStore()

	// Load the local self-signed certificate (see README for generation).
	cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		log.Fatalf("failed to load server.crt/server.key: %v\n"+
			"Generate them first (see README.md).", err)
	}

	// Advertise both HTTP/2 and HTTP/1.1 over ALPN. Real browsers prefer h2, so
	// offering it keeps the negotiated protocol consistent with a genuine
	// browser session (all still inside the TLS/HTTPS tunnel).
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	// Raw TCP listener, wrapped so we can peek each ClientHello, then wrapped
	// again by tls.NewListener for the actual handshake.
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", addr, err)
	}
	peekLn := &fpListener{Listener: rawLn, store: store}
	tlsLn := tls.NewListener(peekLn, tlsCfg)

	srv := &http.Server{
		Handler:      handler(store),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	}

	// Enable HTTP/2 on this server. Because we drive the listener manually with
	// srv.Serve (instead of ListenAndServeTLS), h2 is not auto-enabled, so we
	// register it explicitly. When a client negotiates "h2" via ALPN, the
	// standard library hands the connection to the HTTP/2 handler; "http/1.1"
	// clients are served over HTTP/1.1. Either way the transport is HTTPS.
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		log.Fatalf("failed to enable HTTP/2: %v", err)
	}

	log.Printf("Anti-Bot Detection Server listening on https://localhost%s (HTTP/2 + HTTP/1.1)", addr)
	log.Printf("Waiting for connections. Try bot_standard, bot_hardened, bot_iphone.")
	if err := srv.Serve(tlsLn); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
