package whitelist

import (
	"fmt"
	"net"
	"net/http"
	"path"
	"strings"
)

type Matcher struct {
	patterns []string
}

func NewMatcher(patterns []string) (*Matcher, error) {
	normalized := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		if _, err := path.Match(pattern, "example.com"); err != nil {
			return nil, fmt.Errorf("invalid whitelist pattern %q: %w", pattern, err)
		}
		normalized = append(normalized, pattern)
	}
	return &Matcher{patterns: normalized}, nil
}

func (m *Matcher) MatchRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	return m.MatchHost(firstNonEmpty(req.URL.Host, req.Host))
}

func (m *Matcher) MatchHost(host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	if len(m.patterns) == 0 {
		return false
	}
	for _, pattern := range m.patterns {
		if pattern == "*" {
			return true
		}
		if ok, _ := path.Match(pattern, host); ok {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}

	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		return strings.Trim(parsedHost, "[]")
	}
	return strings.Trim(host, "[]")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
