//go:build hardened

// Component 3: Advanced Evasion Client (the hardened bot)
//
// This client defeats the detection server by making its cryptographic layer
// tell the SAME story as its HTTP headers. Instead of Go's native crypto/tls,
// it uses uTLS (github.com/refraction-networking/utls) to emit a byte-for-byte
// Google Chrome ClientHello — including GREASE values, the full extension set,
// and Chrome's exact cipher ordering. The resulting JA4 fingerprint matches a
// real Chrome browser, so it is consistent with the spoofed Chrome User-Agent
// and the correlation engine lets it through with 200 OK.
//
// It also shows WHERE a residential proxy tunnel would sit: all traffic is
// dialed through a single pluggable dialer, so the TCP exit IP (residential)
// and the TLS fingerprint (Chrome) stay coherent end to end.
//
// This file demonstrates the SUCCESS case.
package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
	// For a real residential-proxy setup you would also import:
	//   "golang.org/x/net/proxy"
	// which provides a SOCKS5 dialer (see dialThroughProxy below).
)

// ---------------------------------------------------------------------------
// Proxy configuration
// ---------------------------------------------------------------------------
//
// A residential proxy exit is what gives the connection a trustworthy source
// IP. The KEY INSIGHT is coherence: the proxy must carry the TCP bytes of our
// Chrome-shaped TLS handshake unchanged. A SOCKS5 proxy (layer 4) is ideal
// because it forwards raw TCP and never re-terminates TLS, so our uTLS
// ClientHello reaches the server byte-for-byte. An HTTP CONNECT proxy works
// the same way (it tunnels raw TCP after the CONNECT). Avoid any "MITM" proxy
// that terminates TLS, because it would replace our carefully crafted
// ClientHello with its own fingerprint and give the game away.

// proxyConfig toggles whether we tunnel through a local residential proxy.
type proxyConfig struct {
	Enabled bool   // set true to route via the proxy below
	Scheme  string // "socks5" or "http"
	Addr    string // e.g. "127.0.0.1:1080" for a local SOCKS5 tunnel
}

// For the local lab we dial the server directly. Flip Enabled to true and point
// Addr at your local residential-proxy tunnel to exercise the full path.
var proxy = proxyConfig{
	Enabled: false,
	Scheme:  "socks5",
	Addr:    "127.0.0.1:1080",
}

// dial returns a raw TCP connection to host, either directly or through the
// configured proxy. This is the single choke point where the residential exit
// is applied, keeping the IP layer and the TLS layer consistent.
func dial(host string) (net.Conn, error) {
	if !proxy.Enabled {
		return net.DialTimeout("tcp", host, 10*time.Second)
	}
	return dialThroughProxy(host)
}

// dialThroughProxy shows how the residential tunnel would be wired in. It is
// written against golang.org/x/net/proxy so it stays illustrative without
// pulling the dependency into the default build path.
func dialThroughProxy(host string) (net.Conn, error) {
	// --- SOCKS5 residential tunnel (recommended) -------------------------
	//
	//   import "golang.org/x/net/proxy"
	//
	//   auth := &proxy.Auth{User: "residential-user", Password: "secret"}
	//   d, err := proxy.SOCKS5("tcp", proxy.Addr, auth, proxy.Direct)
	//   if err != nil { return nil, err }
	//   return d.Dial("tcp", host)
	//
	// The SOCKS5 dialer forwards raw TCP, so the uTLS ClientHello built below
	// travels through the residential exit completely unmodified.
	//
	// --- HTTP CONNECT tunnel (alternative) -------------------------------
	//
	//   c, _ := net.Dial("tcp", proxy.Addr)
	//   fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	//   // read and verify the "HTTP/1.1 200 Connection established" reply,
	//   // then hand `c` straight to utls.UClient — again, raw TCP passthrough.
	//
	// Until a real tunnel is configured we fail loudly rather than silently
	// leaking the machine's own IP.
	return nil, fmt.Errorf(
		"proxy.Enabled is true but no live %s proxy is wired at %s; "+
			"see the commented SOCKS5/HTTP CONNECT code in dialThroughProxy",
		proxy.Scheme, proxy.Addr)
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

func main() {
	const (
		host       = "localhost:8443"
		serverName = "localhost"
		path       = "/"
	)

	// Spoofed Chrome-on-Windows headers — identical to the standard bot, so the
	// ONLY difference between failure and success is the TLS layer.
	userAgent := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	secChUa := `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`

	// 1. Raw TCP connection (direct, or through the residential proxy).
	raw, err := dial(host)
	if err != nil {
		log.Fatalf("dial failed: %v", err)
	}
	defer raw.Close()

	// 2. Wrap the connection with uTLS and impersonate Chrome 120's ClientHello.
	//    HelloChrome_120 reproduces Chrome's exact cipher list, extension order
	//    and GREASE placement, so the server's JA4 will match a real browser.
	uConf := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // lab-only: accept the self-signed cert
		NextProtos:         []string{"http/1.1"},
	}
	uConn := utls.UClient(raw, uConf, utls.HelloChrome_120)
	defer uConn.Close()

	log.Printf("[bot_hardened] performing uTLS handshake impersonating Chrome 120")
	if err := uConn.Handshake(); err != nil {
		log.Fatalf("uTLS handshake failed: %v", err)
	}
	log.Printf("[bot_hardened] handshake OK, negotiated ALPN=%q version=0x%04x",
		uConn.ConnectionState().NegotiatedProtocol, uConn.ConnectionState().Version)

	// 3. Speak HTTP/1.1 manually over the impersonated TLS connection, sending
	//    the same forged browser headers as the standard bot.
	req, err := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		log.Fatalf("failed to build request: %v", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept",
		"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"+
			"image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Ch-Ua", secChUa)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Upgrade-Insecure-Requests", "1")

	if err := req.Write(uConn); err != nil {
		log.Fatalf("failed to write request over uTLS conn: %v", err)
	}

	// 4. Read the HTTP response off the same connection.
	resp, err := http.ReadResponse(bufio.NewReader(uConn), req)
	if err != nil {
		log.Fatalf("failed to read response: %v", err)
	}
	defer resp.Body.Close()

	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)

	fmt.Println("=========================================================")
	fmt.Printf("HTTP status : %s\n", resp.Status)
	fmt.Printf("Server body :\n%s\n", string(buf[:n]))
	fmt.Println("=========================================================")

	if resp.StatusCode == http.StatusOK {
		fmt.Println("RESULT: ALLOWED — evasion successful.")
		fmt.Println("The Chrome TLS fingerprint now matches the Chrome User-Agent.")
	} else {
		fmt.Printf("RESULT: blocked (%s) — check the uTLS profile.\n", resp.Status)
	}
}
