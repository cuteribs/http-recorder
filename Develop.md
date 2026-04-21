# Develop.md

## Overview

This project is a Go forward proxy that:

- MITMs only whitelisted HTTPS hosts
- forwards non-whitelisted hosts directly
- writes captured traffic to a HAR file
- accepts self-signed upstream TLS certificates by default

## Project layout

- `main.go`: startup, proxy wiring, MITM vs direct CONNECT behavior
- `internal/config`: JSON config loading plus CLI override handling
- `internal/whitelist`: wildcard host matching
- `internal/proxylog`: GoProxy log filtering for harmless handshake EOF noise
- `internal/certs`: generated CA load/create logic
- `internal/capture`: exchange model and HAR persistence

## Behavior notes

- The whitelist governs capture, not basic reachability.
- A non-whitelisted HTTPS host uses `CONNECT` passthrough, so there is no MITM and no HAR entry.
- `*` means capture every host.
- The filtered `Cannot handshake client ... EOF` warning is a common client-abort case during MITM setup.

## Local development

Format, test, and build:

```bash
gofmt -w .
go test ./...
go build ./...
```

Run with defaults:

```bash
go run .
```

Run with config:

```bash
go run . -config dist/http-recorder.json
```

## Release builds

Linux x64:

```bash
GOOS=linux GOARCH=amd64 go build -o dist/http-recorder-linux-amd64 .
```

Windows x64:

```bash
GOOS=windows GOARCH=amd64 go build -o dist/http-recorder-windows-amd64.exe .
```

Default release config:

```json
{
  "listen": ":8080",
  "har_path": "http-recorder.har",
  "ca_cert": "mitm-ca.pem",
  "ca_key": "mitm-ca-key.pem",
  "insecure_upstream": true,
  "verbose": false,
  "whitelist": ["*"]
}
```

Because config file paths are resolved relative to the config file, `dist/http-recorder.json` can live beside the built binaries.

## Testing ideas

- verify a whitelisted HTTPS host produces a HAR entry
- verify a non-whitelisted HTTPS host tunnels successfully without a HAR entry
- verify gzip JSON responses are readable in HAR
- verify wildcard patterns like `*.example.com` match subdomains only
