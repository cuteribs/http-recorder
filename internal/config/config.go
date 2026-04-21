package config

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type Settings struct {
	ListenAddr            string   `json:"listen"`
	HARPath               string   `json:"har_path"`
	CACertPath            string   `json:"ca_cert"`
	CAKeyPath             string   `json:"ca_key"`
	AllowInsecureUpstream bool     `json:"insecure_upstream"`
	VerboseProxyLogging   bool     `json:"verbose"`
	Whitelist             []string `json:"whitelist"`
	ConfigPath            string   `json:"-"`
}

type fileSettings struct {
	ListenAddr            *string  `json:"listen"`
	HARPath               *string  `json:"har_path"`
	CACertPath            *string  `json:"ca_cert"`
	CAKeyPath             *string  `json:"ca_key"`
	AllowInsecureUpstream *bool    `json:"insecure_upstream"`
	VerboseProxyLogging   *bool    `json:"verbose"`
	Whitelist             []string `json:"whitelist"`
}

func Default() Settings {
	return Settings{
		ListenAddr:            ":8080",
		HARPath:               "captures.har",
		CACertPath:            filepath.Join("certs", "mitm-ca.pem"),
		CAKeyPath:             filepath.Join("certs", "mitm-ca-key.pem"),
		AllowInsecureUpstream: true,
		VerboseProxyLogging:   false,
		Whitelist:             []string{"*"},
	}
}

func Load(args []string) (Settings, error) {
	cfg := Default()

	configPath, err := parseConfigPath(args)
	if err != nil {
		return Settings{}, err
	}
	if configPath != "" {
		fileCfg, err := loadFile(configPath)
		if err != nil {
			return Settings{}, err
		}
		fileCfg = resolveFilePaths(filepath.Dir(configPath), fileCfg)
		cfg = merge(cfg, fileCfg)
		cfg.ConfigPath = configPath
	}

	fs := flag.NewFlagSet("http-recorder", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	listen := fs.String("listen", cfg.ListenAddr, "address for the proxy to listen on")
	harPath := fs.String("har", cfg.HARPath, "HAR file path for captured exchanges")
	caCert := fs.String("ca-cert", cfg.CACertPath, "path to the MITM CA certificate PEM file")
	caKey := fs.String("ca-key", cfg.CAKeyPath, "path to the MITM CA private key PEM file")
	insecure := fs.Bool("insecure-upstream", cfg.AllowInsecureUpstream, "skip upstream TLS certificate verification so self-signed certificates are accepted")
	verbose := fs.Bool("verbose", cfg.VerboseProxyLogging, "enable verbose proxy request logging")
	whitelist := fs.String("whitelist", strings.Join(cfg.Whitelist, ","), "comma-separated whitelist host patterns; '*' matches all hosts")
	configFlag := fs.String("config", configPath, "path to a JSON config file")

	if err := fs.Parse(args); err != nil {
		return Settings{}, err
	}

	cfg.ListenAddr = *listen
	cfg.HARPath = *harPath
	cfg.CACertPath = *caCert
	cfg.CAKeyPath = *caKey
	cfg.AllowInsecureUpstream = *insecure
	cfg.VerboseProxyLogging = *verbose
	cfg.Whitelist = parseList(*whitelist)
	cfg.ConfigPath = *configFlag

	if err := validate(cfg); err != nil {
		return Settings{}, err
	}
	return cfg, nil
}

func loadFile(path string) (fileSettings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return fileSettings{}, fmt.Errorf("read config file: %w", err)
	}

	var cfg fileSettings
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return fileSettings{}, fmt.Errorf("parse config file: %w", err)
	}
	return cfg, nil
}

func merge(base Settings, override fileSettings) Settings {
	cfg := base
	if override.ListenAddr != nil {
		cfg.ListenAddr = strings.TrimSpace(*override.ListenAddr)
	}
	if override.HARPath != nil {
		cfg.HARPath = strings.TrimSpace(*override.HARPath)
	}
	if override.CACertPath != nil {
		cfg.CACertPath = strings.TrimSpace(*override.CACertPath)
	}
	if override.CAKeyPath != nil {
		cfg.CAKeyPath = strings.TrimSpace(*override.CAKeyPath)
	}
	if override.Whitelist != nil {
		cfg.Whitelist = trimList(override.Whitelist)
	}
	if override.AllowInsecureUpstream != nil {
		cfg.AllowInsecureUpstream = *override.AllowInsecureUpstream
	}
	if override.VerboseProxyLogging != nil {
		cfg.VerboseProxyLogging = *override.VerboseProxyLogging
	}
	return cfg
}

func resolveFilePaths(baseDir string, cfg fileSettings) fileSettings {
	if cfg.HARPath != nil {
		value := resolveIfRelative(baseDir, *cfg.HARPath)
		cfg.HARPath = &value
	}
	if cfg.CACertPath != nil {
		value := resolveIfRelative(baseDir, *cfg.CACertPath)
		cfg.CACertPath = &value
	}
	if cfg.CAKeyPath != nil {
		value := resolveIfRelative(baseDir, *cfg.CAKeyPath)
		cfg.CAKeyPath = &value
	}
	return cfg
}

func validate(cfg Settings) error {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return fmt.Errorf("listen address cannot be empty")
	}
	if strings.TrimSpace(cfg.HARPath) == "" {
		return fmt.Errorf("HAR path cannot be empty")
	}
	if strings.TrimSpace(cfg.CACertPath) == "" {
		return fmt.Errorf("CA cert path cannot be empty")
	}
	if strings.TrimSpace(cfg.CAKeyPath) == "" {
		return fmt.Errorf("CA key path cannot be empty")
	}
	return nil
}

func parseConfigPath(args []string) (string, error) {
	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch {
		case arg == "-config" || arg == "--config":
			if index+1 >= len(args) {
				return "", fmt.Errorf("missing value for %s", arg)
			}
			return args[index+1], nil
		case strings.HasPrefix(arg, "-config="):
			return strings.TrimPrefix(arg, "-config="), nil
		case strings.HasPrefix(arg, "--config="):
			return strings.TrimPrefix(arg, "--config="), nil
		}
	}
	return "", nil
}

func parseList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return trimList(strings.Split(raw, ","))
}

func resolveIfRelative(baseDir, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(baseDir, value)
}

func trimList(values []string) []string {
	trimmed := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			trimmed = append(trimmed, value)
		}
	}
	return trimmed
}
