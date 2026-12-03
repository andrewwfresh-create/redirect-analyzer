package ssrf

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"redirect-analyzer/internal/models"
)

type stubResolver struct {
	records map[string][]net.IP
	err     error
}

func (r *stubResolver) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	if r.err != nil {
		return nil, r.err
	}
	ips, ok := r.records[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return ips, nil
}

type stubBlacklist struct {
	rules []models.BlacklistRule
	err   error
}

func (b *stubBlacklist) ListBlacklist(_ context.Context) ([]models.BlacklistRule, error) {
	return b.rules, b.err
}

func TestIsPrivateOrReservedIP_AllRanges(t *testing.T) {
	cases := []struct {
		ip          string
		wantBlocked bool
	}{
		// Loopback
		{"127.0.0.1", true},
		{"127.255.255.254", true},
		{"::1", true},
		// RFC 1918
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"192.168.0.1", true},
		{"192.168.255.254", true},
		// Cloud Metadata & Link-Local
		{"169.254.169.254", true},
		{"169.254.0.1", true},
		{"fe80::1", true},
		// Unspecified, CGNAT, Multicast, IPv6 Unique Local, IPv4-mapped IPv6
		{"0.0.0.0", true},
		{"100.64.0.1", true},
		{"224.0.0.1", true},
		{"::", true},
		{"fc00::1", true},
		{"fd12:3456:789a::1", true},
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"::ffff:10.0.0.5", true},
		// Public boundary neighbors (MUST be allowed)
		{"172.15.255.255", false},
		{"172.32.0.1", false},
		{"11.0.0.1", false},
		{"93.184.216.34", false},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2606:2800:220:1:248:1893:25c8:1946", false},
	}

	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("failed to parse test IP %q", tc.ip)
			}
			got := IsPrivateOrReservedIP(ip)
			if got != tc.wantBlocked {
				t.Fatalf("IsPrivateOrReservedIP(%s) = %v; want %v", tc.ip, got, tc.wantBlocked)
			}
		})
	}

	if !IsPrivateOrReservedIP(nil) {
		t.Fatal("nil IP must be treated as blocked")
	}
}

func TestSafeDialContext_DNSRebindingAndBlacklist(t *testing.T) {
	ctx := context.Background()

	t.Run("dials_verified_ip_directly_no_second_lookup", func(t *testing.T) {
		var dialedAddr string
		guard := &Guard{
			Resolver: &stubResolver{records: map[string][]net.IP{
				"public.example.org": {net.ParseIP("93.184.216.34")},
			}},
			DialTimeout: time.Second,
			BaseDialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				dialedAddr = addr
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}

		conn, err := guard.SafeDialContext(ctx, "tcp", "public.example.org:443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		_ = conn.Close()
		if dialedAddr != "93.184.216.34:443" {
			t.Fatalf("SafeDialContext dialed %q; expected pinned IP 93.184.216.34:443", dialedAddr)
		}
	})

	t.Run("multi_a_record_containing_private_ip_blocked", func(t *testing.T) {
		guard := &Guard{
			Resolver: &stubResolver{records: map[string][]net.IP{
				"dual.attacker.test": {net.ParseIP("93.184.216.34"), net.ParseIP("127.0.0.1")},
			}},
		}
		_, err := guard.SafeDialContext(ctx, "tcp", "dual.attacker.test:80")
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked on mixed public+private A records, got %v", err)
		}
	})

	t.Run("direct_cloud_metadata_ip_blocked", func(t *testing.T) {
		guard := NewGuard(nil, time.Second)
		_, err := guard.SafeDialContext(ctx, "tcp", "169.254.169.254:80")
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked, got %v", err)
		}
	})

	t.Run("dynamic_cidr_blacklist_blocks_public_ip", func(t *testing.T) {
		guard := &Guard{
			Resolver: &stubResolver{records: map[string][]net.IP{
				"blocked.example.org": {net.ParseIP("93.184.216.34")},
			}},
			Blacklist: &stubBlacklist{rules: []models.BlacklistRule{
				{Entry: "93.184.216.0/24", EntryType: "cidr", Reason: "test block"},
			}},
		}
		_, err := guard.SafeDialContext(ctx, "tcp", "blocked.example.org:443")
		if !errors.Is(err, ErrBlacklisted) {
			t.Fatalf("expected ErrBlacklisted, got %v", err)
		}
	})

	t.Run("dynamic_domain_blacklist_blocks_subdomain", func(t *testing.T) {
		guard := &Guard{
			Resolver: &stubResolver{records: map[string][]net.IP{
				"sub.evil.example": {net.ParseIP("93.184.216.34")},
			}},
			Blacklist: &stubBlacklist{rules: []models.BlacklistRule{
				{Entry: "evil.example", EntryType: "domain", Reason: "phishing"},
			}},
		}
		_, err := guard.SafeDialContext(ctx, "tcp", "sub.evil.example:80")
		if !errors.Is(err, ErrBlacklisted) {
			t.Fatalf("expected ErrBlacklisted for subdomain, got %v", err)
		}
	})

	t.Run("blacklist_storage_error_fails_closed", func(t *testing.T) {
		guard := &Guard{
			Resolver: &stubResolver{records: map[string][]net.IP{
				"ok.example.org": {net.ParseIP("93.184.216.34")},
			}},
			Blacklist: &stubBlacklist{err: errors.New("db unavailable")},
		}
		_, err := guard.SafeDialContext(ctx, "tcp", "ok.example.org:80")
		if err == nil {
			t.Fatal("expected fail-closed error when blacklist provider fails")
		}
	})

	t.Run("dns_failure_returns_err", func(t *testing.T) {
		guard := &Guard{
			Resolver: &stubResolver{err: errors.New("nxdomain")},
		}
		_, err := guard.SafeDialContext(ctx, "tcp", "nonexistent.invalid:80")
		if !errors.Is(err, ErrDNSResolveFail) {
			t.Fatalf("expected ErrDNSResolveFail, got %v", err)
		}
	})
}
