# HTTP Recorder

`http-recorder` is a Go forward proxy that forwards HTTP/HTTPS traffic, accepts self-signed upstream TLS certificates, and writes captured traffic into a single `.har` file.

## Features

- HTTP and HTTPS forward proxy
- HTTPS MITM capture for whitelisted hosts
- Direct passthrough for hosts outside the whitelist
- Self-signed upstream TLS certificates accepted by default
- HAR output instead of per-request folders
- Wildcard whitelist support, including `*`
- Optional JSON config file

## Quick start

Run with defaults:

```bash
go run . -listen :8080
```

Default output:

- HAR file: `captures.har`
- CA certificate: `certs/mitm-ca.pem`
- CA key: `certs/mitm-ca-key.pem`
- whitelist: `*`
- release config file: `dist/http-recorder.json`

On first start, the proxy creates the CA certificate and key if they do not exist.

## HTTPS trust

To capture HTTPS requests and responses, the client must trust the generated CA certificate.

Example with `curl`:

```bash
curl -x http://127.0.0.1:8080 \
  --cacert certs/mitm-ca.pem \
  https://example.com
```

## HAR output

Captured traffic is appended to a HAR file:

```bash
go run . -har captures.har
```

Each HAR entry includes:

- request method, URL, headers, query string, and body
- response status, headers, and body
- timing data
- proxy session metadata in `_session`, `_clientAddr`, and `_tlsIntercepted`

Readable payload behavior:

- JSON bodies are pretty-printed
- gzip and deflate text payloads are decoded for HAR text
- binary payloads are base64-encoded in HAR

## Whitelist behavior

The whitelist controls which hosts are MITM-captured.

- matching hosts: proxied and captured into HAR
- non-matching hosts: forwarded directly without capture

Examples:

- `*`
- `*.example.com`
- `api.internal.local`

CLI example:

```bash
go run . -whitelist "*.example.com,api.internal.local"
```

Quote wildcard patterns in your shell.

## Config file

The default release config lives at `dist/http-recorder.json`.

Use `-config` with a JSON file:

```json
{
  "listen": ":8080",
  "har_path": "http-recorder.har",
  "ca_cert": "mitm-ca.pem",
  "ca_key": "mitm-ca-key.pem",
  "insecure_upstream": true,
  "verbose": false,
  "whitelist": ["*", "*.example.com"]
}
```

Run with it:

```bash
go run . -config dist/http-recorder.json
```

Paths inside a config file are resolved relative to that config file, so the default file in `dist/` works directly with the release binaries.

CLI flags override config file values.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-config` | empty | JSON config file path |
| `-listen` | `:8080` | Proxy listen address |
| `-har` | `captures.har` | HAR output file |
| `-ca-cert` | `certs/mitm-ca.pem` | MITM CA certificate path |
| `-ca-key` | `certs/mitm-ca-key.pem` | MITM CA private key path |
| `-insecure-upstream` | `true` | Skip upstream TLS verification |
| `-verbose` | `false` | Enable verbose proxy logging |
| `-whitelist` | `*` | Comma-separated host patterns to capture |

## Release files

- `dist/http-recorder-linux-amd64`
- `dist/http-recorder-windows-amd64.exe`
- `dist/http-recorder.json`

## Note on the npm registry handshake warning

The noisy `WARN: Cannot handshake client ... EOF` case is treated as a harmless client-abort during MITM setup. In practice, the clean fix is to keep only the domains you actually want to inspect in the whitelist, so everything else is forwarded directly.
