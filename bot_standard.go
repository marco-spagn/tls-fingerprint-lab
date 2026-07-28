//go:build standard

// Component 2: Standard Automation Client (the naive bot)
//
// This client does exactly what a first-generation scraper does: it uses Go's
// native net/http stack and simply *spoofs* the HTTP headers to look like
// Google Chrome. It sets a convincing User-Agent, Accept-Language and
// Sec-CH-UA hint.
//
// What it CANNOT change is the TLS ClientHello. Go's crypto/tls emits its own
// cipher list and extension set and — crucially — never sends GREASE values.
// The detection server therefore sees a "Chrome" User-Agent riding on a Go
// standard-library TLS fingerprint, flags the reputation discrepancy, and
// answers 403 Forbidden.
//
// This file demonstrates the FAILURE case.
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// Spoofed headers of a current Chrome-on-Windows build.
const (
	fakeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	fakeSecChUa         = `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`
	fakeSecChUaPlatform = `"Windows"`
	fakeAcceptLanguage  = "en-US,en;q=0.9"
)

func main() {
	const target = "https://localhost:8443/"

	// InsecureSkipVerify is used ONLY because the server presents a local
	// self-signed certificate. This is a lab convenience, never a production
	// setting. Note we do NOT touch the ClientHello here — that is the point:
	// the native TLS stack fingerprint is left untouched and detectable.
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // lab-only: trust the self-signed cert
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
	}

	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		log.Fatalf("failed to build request: %v", err)
	}

	// Carefully forge browser-grade HTTP headers.
	req.Header.Set("User-Agent", fakeUserAgent)
	req.Header.Set("Accept",
		"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"+
			"image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Language", fakeAcceptLanguage)
	req.Header.Set("Sec-Ch-Ua", fakeSecChUa)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", fakeSecChUaPlatform)
	req.Header.Set("Upgrade-Insecure-Requests", "1")

	log.Printf("[bot_standard] sending request with a SPOOFED Chrome User-Agent")
	log.Printf("[bot_standard] but the TLS ClientHello is Go's native stack (no GREASE)")

	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	fmt.Println("=========================================================")
	fmt.Printf("HTTP status : %s\n", resp.Status)
	fmt.Printf("Server body :\n%s\n", string(body))
	fmt.Println("=========================================================")

	if resp.StatusCode == http.StatusForbidden {
		fmt.Println("RESULT: BLOCKED — exactly as expected.")
		fmt.Println("The header spoof was defeated by the TLS fingerprint mismatch.")
	} else {
		fmt.Println("RESULT: allowed — unexpected for the standard client.")
	}
}
