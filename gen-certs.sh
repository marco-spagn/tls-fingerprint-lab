#!/usr/bin/env bash
# Generate the local self-signed certificate used by server.go.
# Produces server.crt and server.key valid for localhost / 127.0.0.1.
set -euo pipefail

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout server.key -out server.crt \
  -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

echo "Created server.crt and server.key"
