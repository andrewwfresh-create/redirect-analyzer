package validator

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestValidateURL_EquivalenceAndBoundaries(t *testing.T) {
	base := "https://example.org/"
	url2047 := base + strings.Repeat("a", MaxURLLength-1-len(base))
	url2048 := base + strings.Repeat("a", MaxURLLength-len(base))
	url2049 := base + strings.Repeat("a", MaxURLLength+1-len(base))
	// Multibyte UTF-8 characters: 1020 Cyrillic chars = 2040 bytes + 20 ASCII = 2060 bytes (> 2048 bytes!)
	urlUTF8OverByteLimit := base + strings.Repeat("ї", 1020)

	cases := []struct {
		name    string
		input   string
		wantErr error
		anyErr  bool
	}{
		{name: "valid_https", input: "https://example.org/path?a=1", wantErr: nil},
		{name: "valid_http_with_port", input: "http://example.org:8080/test", wantErr: nil},
		{name: "valid_trimmed_spaces", input: "  https://example.org/ok  ", wantErr: nil},
		{name: "boundary_L_minus_1_2047_bytes", input: url2047, wantErr: nil},
		{name: "boundary_L_exact_2048_bytes", input: url2048, wantErr: nil},
		{name: "boundary_L_plus_1_2049_bytes", input: url2049, wantErr: ErrURLTooLong},
		{name: "boundary_utf8_bytes_vs_runes", input: urlUTF8OverByteLimit, wantErr: ErrURLTooLong},
		{name: "empty_string", input: "", wantErr: ErrEmptyURL},
		{name: "whitespace_only", input: "   \t  ", wantErr: ErrEmptyURL},
		{name: "scheme_ftp_rejected", input: "ftp://files.example.org/a.txt", wantErr: ErrUnsupportedScheme},
		{name: "scheme_file_rejected", input: "file:///etc/passwd", wantErr: ErrUnsupportedScheme},
		{name: "scheme_javascript_rejected", input: "javascript:alert(1)", wantErr: ErrUnsupportedScheme},
		{name: "scheme_gopher_rejected", input: "gopher://127.0.0.1:6379/_INFO", wantErr: ErrUnsupportedScheme},
		{name: "missing_scheme", input: "example.org/path", wantErr: ErrUnsupportedScheme},
		{name: "missing_host", input: "https:///only-path", wantErr: ErrMissingHost},
		{name: "embedded_userinfo_rejected", input: "https://admin:secret@example.org/", anyErr: true},
		{name: "control_char_crlf_rejected", input: "https://example.org/\r\nX-Injected: 1", wantErr: ErrInvalidControl},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ValidateURL(tc.input)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateURL(%q) err = %v; want %v", tc.name, err, tc.wantErr)
				}
				return
			}
			if tc.anyErr {
				if err == nil {
					t.Fatalf("ValidateURL(%q) succeeded (%v); expected error", tc.name, parsed)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateURL(%q) unexpected error: %v", tc.name, err)
			}
			if parsed == nil || parsed.Hostname() == "" {
				t.Fatalf("ValidateURL(%q) returned invalid parsed URL: %v", tc.name, parsed)
			}
		})
	}
}

func TestValidateAnalyzeOptions_Boundaries(t *testing.T) {
	ua255 := strings.Repeat("x", MaxUserAgentLength-1)
	ua256 := strings.Repeat("x", MaxUserAgentLength)
	ua257 := strings.Repeat("x", MaxUserAgentLength+1)

	cases := []struct {
		name        string
		maxHops     int
		timeoutSec  int
		ua          string
		wantHops    int
		wantTimeout int
		wantErr     error
	}{
		{name: "defaults_zero", maxHops: 0, timeoutSec: 0, ua: "", wantHops: 15, wantTimeout: 3},
		{name: "min_boundaries", maxHops: 1, timeoutSec: 1, ua: "CustomUA/1.0", wantHops: 1, wantTimeout: 1},
		{name: "max_boundaries", maxHops: 15, timeoutSec: 10, ua: ua256, wantHops: 15, wantTimeout: 10},
		{name: "ua_255_valid", maxHops: 5, timeoutSec: 5, ua: ua255, wantHops: 5, wantTimeout: 5},
		{name: "hops_negative", maxHops: -1, timeoutSec: 3, wantErr: ErrInvalidMaxHops},
		{name: "hops_16_exceeds", maxHops: 16, timeoutSec: 3, wantErr: ErrInvalidMaxHops},
		{name: "timeout_negative", maxHops: 5, timeoutSec: -2, wantErr: ErrInvalidTimeout},
		{name: "timeout_11_exceeds", maxHops: 5, timeoutSec: 11, wantErr: ErrInvalidTimeout},
		{name: "ua_257_exceeds", maxHops: 5, timeoutSec: 3, ua: ua257, wantErr: ErrInvalidUserAgent},
		{name: "ua_crlf_injection", maxHops: 5, timeoutSec: 3, ua: "Agent\r\nX-Evil: 1", wantErr: ErrInvalidUserAgent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hops, timeout, ua, err := ValidateAnalyzeOptions(tc.maxHops, tc.timeoutSec, tc.ua)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got err=%v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if hops != tc.wantHops || timeout != tc.wantTimeout {
				t.Fatalf("got hops=%d timeout=%d; want hops=%d timeout=%d", hops, timeout, tc.wantHops, tc.wantTimeout)
			}
			if ua == "" {
				t.Fatalf("expected non-empty normalized User-Agent")
			}
		})
	}
}

func TestValidateBlacklistEntry(t *testing.T) {
	cases := []struct {
		name      string
		entry     string
		entryType string
		wantEntry string
		wantErr   bool
	}{
		{name: "single_ipv4_normalized_to_32", entry: "203.0.113.5", entryType: "cidr", wantEntry: "203.0.113.5/32"},
		{name: "ipv4_cidr_valid", entry: "198.51.100.0/24", entryType: "cidr", wantEntry: "198.51.100.0/24"},
		{name: "ipv6_cidr_valid", entry: "2001:db8::/32", entryType: "cidr", wantEntry: "2001:db8::/32"},
		{name: "domain_valid_lowercased", entry: "Phish.Example.ORG", entryType: "domain", wantEntry: "phish.example.org"},
		{name: "empty_entry_rejected", entry: "", entryType: "cidr", wantErr: true},
		{name: "invalid_cidr_rejected", entry: "999.999.999.999/24", entryType: "cidr", wantErr: true},
		{name: "domain_with_path_rejected", entry: "evil.org/path", entryType: "domain", wantErr: true},
		{name: "unknown_type_rejected", entry: "evil.org", entryType: "regex", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := ValidateBlacklistEntry(tc.entry, tc.entryType)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for (%q, %q), got %q", tc.entry, tc.entryType, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantEntry {
				t.Fatalf("got %q, want %q", got, tc.wantEntry)
			}
		})
	}
}

func TestNormalizeURL(t *testing.T) {
	u1, _ := url.Parse("HTTPS://Example.ORG:443#frag")
	u2, _ := url.Parse("https://example.org/")
	if NormalizeURL(u1) != NormalizeURL(u2) {
		t.Fatalf("expected canonical equality: %q != %q", NormalizeURL(u1), NormalizeURL(u2))
	}

	u3, _ := url.Parse("http://EXAMPLE.ORG:80/a?x=1")
	if got := NormalizeURL(u3); got != "http://example.org/a?x=1" {
		t.Fatalf("unexpected normalized URL: %q", got)
	}
}
