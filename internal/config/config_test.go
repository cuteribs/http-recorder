package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigFileAndOverrideWithFlags(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "proxy.json")
	err := os.WriteFile(configPath, []byte(`{
  "listen": ":9000",
  "har_path": "from-config.har",
  "ca_cert": "certs/a.pem",
  "ca_key": "certs/a-key.pem",
  "insecure_upstream": false,
  "verbose": true,
  "whitelist": ["*.example.com"]
}`), 0o644)
	if err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load([]string{
		"-config", configPath,
		"-listen", ":8081",
		"-whitelist", "*,api.internal.local",
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	if cfg.ListenAddr != ":8081" {
		t.Fatalf("expected CLI listen override, got %q", cfg.ListenAddr)
	}
	if cfg.HARPath != filepath.Join(filepath.Dir(configPath), "from-config.har") {
		t.Fatalf("expected HAR path from file, got %q", cfg.HARPath)
	}
	if cfg.AllowInsecureUpstream {
		t.Fatalf("expected insecure_upstream=false from config file")
	}
	if !cfg.VerboseProxyLogging {
		t.Fatalf("expected verbose=true from config file")
	}
	if len(cfg.Whitelist) != 2 || cfg.Whitelist[0] != "*" || cfg.Whitelist[1] != "api.internal.local" {
		t.Fatalf("unexpected whitelist: %#v", cfg.Whitelist)
	}
}

func TestLoadEmptyWhitelistFlag(t *testing.T) {
	cfg, err := Load([]string{"-whitelist", ""})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if len(cfg.Whitelist) != 0 {
		t.Fatalf("expected empty whitelist, got %#v", cfg.Whitelist)
	}
}

func TestLoadResolvesRelativePathsFromConfigFile(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "http-recorder.json")
	err := os.WriteFile(configPath, []byte(`{
  "har_path": "http-recorder.har",
  "ca_cert": "mitm-ca.pem",
  "ca_key": "mitm-ca-key.pem"
}`), 0o644)
	if err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load([]string{"-config", configPath})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	if cfg.HARPath != filepath.Join(dir, "http-recorder.har") {
		t.Fatalf("expected resolved HAR path, got %q", cfg.HARPath)
	}
	if cfg.CACertPath != filepath.Join(dir, "mitm-ca.pem") {
		t.Fatalf("expected resolved CA cert path, got %q", cfg.CACertPath)
	}
	if cfg.CAKeyPath != filepath.Join(dir, "mitm-ca-key.pem") {
		t.Fatalf("expected resolved CA key path, got %q", cfg.CAKeyPath)
	}
}
