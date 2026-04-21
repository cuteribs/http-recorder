package whitelist

import "testing"

func TestMatcherSupportsWildcardHosts(t *testing.T) {
	matcher, err := NewMatcher([]string{"*.example.com"})
	if err != nil {
		t.Fatalf("new matcher: %v", err)
	}

	if !matcher.MatchHost("api.example.com:443") {
		t.Fatal("expected subdomain to match")
	}
	if matcher.MatchHost("example.com:443") {
		t.Fatal("did not expect root domain to match wildcard subdomain pattern")
	}
}

func TestMatcherSupportsMatchAll(t *testing.T) {
	matcher, err := NewMatcher([]string{"*"})
	if err != nil {
		t.Fatalf("new matcher: %v", err)
	}

	if !matcher.MatchHost("registry.npmjs.org:443") {
		t.Fatal("expected '*' to match all hosts")
	}
}

func TestMatcherRequiresWhitelist(t *testing.T) {
	matcher, err := NewMatcher(nil)
	if err != nil {
		t.Fatalf("new matcher: %v", err)
	}

	if matcher.MatchHost("api.example.com") {
		t.Fatal("expected empty whitelist to bypass capture")
	}
}
