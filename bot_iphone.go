//go:build iphone

// Component 3b: iPhone / Safari Evasion Client
//
// Same idea as bot_hardened.go, but impersonating Safari on iOS 17 instead of
// Chrome. Three layers must tell the same story for the detection server to
// return 200:
//
//  1. HTTP headers  -> a genuine iOS 17 / Safari User-Agent (and, importantly,
//     NO Sec-CH-UA header, because Safari — unlike Chromium — never sends it).
//  2. TLS handshake -> uTLS loads Safari's ClientHello profile (HelloSafari_16_0),
//     which carries GREASE and Apple's exact cipher/extension layout.
//  3. HTTP version  -> Safari prefers HTTP/2, so the transport is configured for
//     h2. (Note: the lab server currently advertises only http/1.1 via ALPN, so
//     the connection gracefully falls back to HTTP/1.1. To exercise real h2, add
//     "h2" to the server's tls.Config.NextProtos.)
//
// This file corrects three bugs from the naive draft: the uTLS import path, the
// use of context.Context (there is no net.Context), and it keeps a single
// consistent TLS config.
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Genuine iOS 17 Safari headers. Safari deliberately does NOT emit Sec-CH-UA;
// sending one would itself be an inconsistency the server could flag.
const (
	iosUserAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) " +
		"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
	iosAcceptLang = "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7"
)

func main() {
	const (
		target     = "https://localhost:8443/"
		host       = "localhost:8443"
		serverName = "localhost"
	)

	// Custom dialer: open raw TCP, then wrap it with uTLS using Safari's
	// ClientHello. This is the single point where a residential proxy would be
	// inserted (see dialThroughProxy in bot_hardened.go for the SOCKS5 wiring).
	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		tcpConn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		uConf := &utls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // lab-only: self-signed certificate
		}

		// Load Safari's fingerprint instead of Chrome's. This is the line that
		// makes the JA4 look like an Apple device.
		uConn := utls.UClient(tcpConn, uConf, utls.HelloSafari_16_0)
		if err := uConn.Handshake(); err != nil {
			uConn.Close()
			return nil, err
		}
		return uConn, nil
	}

	transport := &http.Transport{
		DialTLSContext:  dialTLS,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	// Enable HTTP/2 over our uTLS dialer. If the server negotiates http/1.1 via
	// ALPN (as the lab server does today), net/http transparently uses HTTP/1.1.
	if err := http2.ConfigureTransport(transport); err != nil {
		log.Fatalf("failed to configure HTTP/2 transport: %v", err)
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
	}

	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		log.Fatalf("failed to build request: %v", err)
	}

	// Coherent iPhone/Safari headers. No Sec-CH-UA on purpose.
	req.Header.Set("User-Agent", iosUserAgent)
	req.Header.Set("Accept",
		"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", iosAcceptLang)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")

	log.Printf("[bot_iphone] sending request impersonating iOS 17 / Safari (uTLS HelloSafari_16_0)")

	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	fmt.Println("=========================================================")
	fmt.Printf("HTTP status : %s (proto %s)\n", resp.Status, resp.Proto)
	fmt.Printf("Server body :\n%s\n", string(body))
	fmt.Println("=========================================================")

	if resp.StatusCode == http.StatusOK {
		fmt.Println("RESULT: ALLOWED — the Safari TLS fingerprint matches the iPhone User-Agent.")
	} else {
		fmt.Printf("RESULT: BLOCKED (%s) — discrepancy detected.\n", resp.Status)
	}
}
