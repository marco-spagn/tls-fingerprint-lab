# TLS Fingerprint Detection Lab (JA4 / Residential-Proxy Coherence)

A self-contained, **local-only** Go laboratory for studying how modern
anti-bot / WAF systems (Akamai, Cloudflare, DataDome) correlate the
**cryptographic layer** (the TLS `ClientHello` / JA4 fingerprint) with the
**application layer** (HTTP headers) to unmask automation — and how a hardened
client using [uTLS](https://github.com/refraction-networking/utls) restores
coherence between the two.

Everything runs on `localhost`. Nothing here targets a third-party service.
This is an educational testbed for defenders and researchers who want to see,
byte for byte, why spoofing a `User-Agent` is not enough.

## Components

| File               | Role                                                                                 |
|--------------------|--------------------------------------------------------------------------------------|
| `server.go`        | HTTPS detection server on `:8443`. Peeks the raw `ClientHello`, derives a simplified JA4, and runs a correlation engine that returns **403** on a reputation discrepancy. |
| `bot_standard.go`  | Naive bot using Go's native `net/http`. Spoofs Chrome headers but keeps Go's TLS fingerprint → **gets blocked**. |
| `bot_hardened.go`  | Advanced bot using uTLS to impersonate Chrome 120's `ClientHello`. Fingerprint matches the header story → **gets through**. Shows where a SOCKS5/HTTP residential-proxy tunnel plugs in. |
| `bot_iphone.go`    | Advanced bot impersonating **iOS 17 / Safari** via uTLS `HelloSafari_16_0`, with a matching iPhone User-Agent and an HTTP/2-capable transport → **gets through**. |

The three files share one Go module but each declares `func main()`, so they are
separated with **build tags** (`server`, `standard`, `hardened`). You select
which one to build/run with `-tags`.

## Prerequisites

- Go 1.22+
- `openssl` (for the self-signed certificate)

## 1. Generate the local self-signed certificate

The server needs `server.crt` and `server.key` in the project root. Generate a
certificate valid for `localhost` and `127.0.0.1`:

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout server.key -out server.crt \
  -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

This produces:
- `server.key` — the unencrypted private key
- `server.crt` — the self-signed public certificate

(The clients use `InsecureSkipVerify` so they accept this self-signed cert —
a lab convenience only, never a production setting.)

## 2. Download dependencies

```bash
go mod download
# or, to also refresh the go.sum:
go mod tidy
```

## 3. Run the detection server

In terminal 1:

```bash
go run -tags server .
```

You should see:

```
Anti-Bot Detection Server listening on https://localhost:8443
Waiting for connections. Try bot_standard.go and bot_hardened.go.
```

## 4. Run the standard bot (expected: BLOCKED / 403)

In terminal 2:

```bash
go run -tags standard .
```

Client output ends with:

```
HTTP status : 403 Forbidden
RESULT: BLOCKED — exactly as expected.
```

## 5. Run the hardened bot (expected: ALLOWED / 200)

In terminal 2:

```bash
go run -tags hardened .
```

Client output ends with:

```
HTTP status : 200 OK
RESULT: ALLOWED — evasion successful.
```

## 6. Run the iPhone / Safari bot (expected: ALLOWED / 200)

In terminal 2:

```bash
go run -tags iphone .
```

This impersonates iOS 17 / Safari: `HelloSafari_16_0` at the TLS layer, a genuine
iPhone Safari User-Agent, and **no** `Sec-CH-UA` header (Safari never sends one).
The server's correlation engine recognizes real Safari, sees browser-grade GREASE
in the ClientHello, and returns 200. Sending the same iPhone User-Agent from the
native Go client would be blocked, because its JA4 exposes the Go stdlib stack.

The server advertises both `h2` and `http/1.1` via ALPN, so Safari negotiates a
full **HTTP/2 over HTTPS** connection (the client prints the negotiated `proto`).
Everything remains inside the TLS tunnel regardless of the HTTP version.

## How to tell the experiment succeeded (read the server log)

Watch terminal 1. Every request prints a block like this.

**Standard bot — the discrepancy is caught:**

```
[request ] GET / from 127.0.0.1:xxxxx
[headers ] User-Agent    : Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/120.0.0.0 ...
[headers ] Sec-Ch-Ua     : "Not_A Brand";v="8", "Chromium";v="120", ...
[tls     ] JA4           : t13d... (Go stdlib shape)
[tls     ] MaxVersion    : 0x0304  GREASE=false  SNI=true
[VERDICT ] BLOCKED (403) -> UA claims a modern browser but ClientHello has NO GREASE values ...
```

The tell is **`GREASE=false`** under a Chrome User-Agent.

**Hardened bot — the layers agree:**

```
[tls     ] JA4           : t13d... (Chrome shape)
[tls     ] MaxVersion    : 0x0304  GREASE=true  SNI=true
[tls     ] Ciphers=16 Extensions=... ALPN=[http/1.1]
[VERDICT ] ALLOWED (200) -> TLS fingerprint is consistent with the declared User-Agent
```

Now **`GREASE=true`**, the extension set is browser-grade, and the same spoofed
Chrome header set is accepted. Comparing the two `JA4` lines side by side is the
whole point of the lab: identical HTTP headers, different transports, opposite
verdicts.

## How the detection works

1. **Peeking the ClientHello.** Go's `crypto/tls` server does not expose the raw
   handshake, so `server.go` wraps the `net.Listener`, reads the first TLS
   record, parses the `ClientHello` (version, cipher suites, ordered extension
   list, ALPN, signature algorithms, GREASE), then *replays* those bytes into
   the real TLS handshake.
2. **Simplified JA4.** From the parsed hello it builds a JA4-shaped string:
   `t<ver><sni><nCiphers><nExts><alpn>_<hash(ciphers)>_<hash(exts+sigalgs)>`,
   with GREASE values stripped before counting/hashing (per the JA4 spec).
3. **Correlation engine.** If the `User-Agent` claims a modern browser but the
   fingerprint lacks GREASE (native stdlib stack), or is missing client-hint
   headers with a thin extension set, or never offers TLS 1.3, the request is
   rejected with 403 and the reason is logged.

## Residential proxy coherence (Component 3)

`bot_hardened.go` routes every connection through a single `dial()` choke point.
Set `proxy.Enabled = true` and point `proxy.Addr` at a local SOCKS5 tunnel to
exercise the full path. A **SOCKS5** (or HTTP `CONNECT`) proxy is required
because it forwards raw TCP and never re-terminates TLS — so the Chrome-shaped
`ClientHello` reaches the server unmodified, keeping the residential exit IP and
the browser fingerprint coherent. A TLS-terminating (MITM) proxy would overwrite
the fingerprint and defeat the evasion. The wiring for both proxy types is shown
in the commented `dialThroughProxy` function.

## Cleanup

```bash
rm -f server.crt server.key
```

## Legal / ethical note

This lab is for defensive research and education on your own machine. Use the
techniques to understand and improve bot detection, not to violate the terms of
service of systems you do not own.
