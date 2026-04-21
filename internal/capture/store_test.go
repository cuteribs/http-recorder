package capture

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildPayloadPrettifiesJSON(t *testing.T) {
	payload := buildPayload([]byte(`{"service":"proxy","ok":true}`), http.Header{
		"Content-Type": []string{"application/json"},
	})

	if !strings.Contains(payload.Text, "\"service\": \"proxy\"") {
		t.Fatalf("expected prettified json, got %q", payload.Text)
	}
	if payload.Encoding != "" {
		t.Fatalf("expected text payload, got encoding %q", payload.Encoding)
	}
}

func TestBuildPayloadDecodesGzip(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte("hello through gzip")); err != nil {
		t.Fatalf("write gzip: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}

	payload := buildPayload(compressed.Bytes(), http.Header{
		"Content-Type":     []string{"text/plain; charset=utf-8"},
		"Content-Encoding": []string{"gzip"},
	})

	if !strings.Contains(payload.Text, "hello through gzip") {
		t.Fatalf("expected decoded text, got %q", payload.Text)
	}
	if !strings.Contains(payload.Comment, "decoded for HAR") {
		t.Fatalf("expected decode comment, got %q", payload.Comment)
	}
}

func TestBuildPayloadFallsBackToBase64ForBinary(t *testing.T) {
	body := []byte{0x00, 0xff, 0x01, 0x02}
	payload := buildPayload(body, http.Header{
		"Content-Type": []string{"application/octet-stream"},
	})

	if payload.Encoding != "base64" {
		t.Fatalf("expected base64 encoding, got %q", payload.Encoding)
	}
	if payload.Text != base64.StdEncoding.EncodeToString(body) {
		t.Fatalf("expected base64 payload, got %q", payload.Text)
	}
}

func TestStoreSavesHAR(t *testing.T) {
	harPath := filepath.Join(t.TempDir(), "captures.har")
	store, err := NewStore(harPath, nil)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	exchange := &Exchange{
		Session:        7,
		StartedAt:      time.Unix(1700000000, 0).UTC(),
		CompletedAt:    time.Unix(1700000001, 0).UTC(),
		ClientAddr:     "127.0.0.1:12345",
		Method:         http.MethodPost,
		URL:            "https://api.example.com/items?id=1",
		Host:           "api.example.com:443",
		IsTLS:          true,
		RequestProto:   "HTTP/1.1",
		RequestHeader:  http.Header{"Content-Type": []string{"application/json"}, "Host": []string{"api.example.com"}},
		RequestBody:    []byte(`{"hello":"world"}`),
		ResponseProto:  "HTTP/1.1",
		ResponseStatus: "201 Created",
		ResponseCode:   http.StatusCreated,
		ResponseHeader: http.Header{"Content-Type": []string{"application/json"}},
		ResponseBody:   []byte(`{"ok":true}`),
	}

	if err := store.Save(exchange); err != nil {
		t.Fatalf("save HAR: %v", err)
	}

	data, err := os.ReadFile(harPath)
	if err != nil {
		t.Fatalf("read HAR: %v", err)
	}

	var doc archive
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal HAR: %v", err)
	}
	if len(doc.Log.Entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(doc.Log.Entries))
	}
	entry := doc.Log.Entries[0]
	if entry.Request.Method != http.MethodPost {
		t.Fatalf("expected POST request, got %q", entry.Request.Method)
	}
	if entry.Response.Status != http.StatusCreated {
		t.Fatalf("expected 201 response, got %d", entry.Response.Status)
	}
	if entry.Response.StatusText != "Created" {
		t.Fatalf("expected response status text Created, got %q", entry.Response.StatusText)
	}
	if !strings.Contains(entry.Response.Content.Text, "\"ok\": true") {
		t.Fatalf("expected readable response body, got %q", entry.Response.Content.Text)
	}
}
