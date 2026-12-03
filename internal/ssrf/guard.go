package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"redirect-analyzer/internal/models"
)

var (
	ErrSSRFBlocked    = errors.New("SSRF Blocked: Private IP detected")
	ErrBlacklisted    = errors.New("цільовий хост або IP-адреса заблоковані динамічним чорним списком")
	ErrDNSResolveFail = errors.New("помилка резолвінгу DNS")
)

// Resolver abstracts DNS lookups for deterministic testing and DNS Rebinding protection (ADR-001).
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// BlacklistProvider supplies dynamic CIDR/domain blacklist rules (FR-11).
type BlacklistProvider interface {
	ListBlacklist(ctx context.Context) ([]models.BlacklistRule, error)
}

// DialFunc matches net.Dialer.DialContext signature.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type ipCallbackKey struct{}

// WithIPCallback attaches a request-scoped callback to record the verified resolved IP
// safely across concurrent requests sharing a pooled http.Transport.
func WithIPCallback(ctx context.Context, fn func(host string, ip net.IP)) context.Context {
	return context.WithValue(ctx, ipCallbackKey{}, fn)
}

// Guard enforces transport-level SSRF and blacklist controls (FR-04, NFR-03, ADR-001, E-1).
type Guard struct {
	Resolver        Resolver
	Blacklist       BlacklistProvider
	DialTimeout     time.Duration
	BaseDialContext DialFunc
	// AllowedTestTargets restricts local loopback allowance ONLY to explicitly pinned mock stand host:port entries.
	// In production this slice is empty so all loopback/private IPs are strictly blocked.
	AllowedTestTargets map[string]bool
	OnIPResolved       func(host string, ip net.IP)
}

var reservedCIDRs []*net.IPNet

func init() {
	cidrs := []string{
		"0.0.0.0/8",      // Current network (RFC 1122)
		"10.0.0.0/8",     // Private RFC 1918
		"100.64.0.0/10",  // Shared Address Space / CGNAT (RFC 6598)
		"127.0.0.0/8",    // Loopback
		"169.254.0.0/16", // Link-local & Cloud Metadata (AWS/GCP/Azure)
		"172.16.0.0/12",  // Private RFC 1918
		"192.0.0.0/24",   // IETF Protocol Assignments
		"192.0.2.0/24",   // TEST-NET-1
		"192.168.0.0/16", // Private RFC 1918
		"198.18.0.0/15",  // Benchmarking
		"224.0.0.0/4",    // Multicast
		"240.0.0.0/4",    // Reserved
		"::/128",         // IPv6 Unspecified
		"::1/128",        // IPv6 Loopback
		"fc00::/7",       // IPv6 Unique Local
		"fe80::/10",      // IPv6 Link-Local
		"ff00::/8",       // IPv6 Multicast
		"::ffff:0:0/96",  // IPv4-mapped IPv6 (checked after Unmap)
	}
	for _, c := range cidrs {
		if c == "::ffff:0:0/96" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(c)
		if err == nil {
			reservedCIDRs = append(reservedCIDRs, ipNet)
		}
	}
}

// NewGuard constructs a production-safe SSRFGuard.
func NewGuard(blacklist BlacklistProvider, dialTimeout time.Duration) *Guard {
	if dialTimeout <= 0 {
		dialTimeout = 3 * time.Second
	}
	return &Guard{
		Resolver:    net.DefaultResolver,
		Blacklist:   blacklist,
		DialTimeout: dialTimeout,
	}
}

// IsPrivateOrReservedIP returns true if ip belongs to RFC 1918, Loopback, Link-Local,
// Cloud Metadata, CGNAT, Multicast, Unspecified, or IPv6 local equivalents (FR-04, NFR-03).
func IsPrivateOrReservedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// Unmap IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1 or ::ffff:169.254.169.254
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, block := range reservedCIDRs {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckHostAndIPs validates domain and resolved IPs against reserved ranges and dynamic blacklist.
func (g *Guard) CheckHostAndIPs(ctx context.Context, host, port string, ips []net.IP) (net.IP, error) {
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: DNS не повернув жодної IP-адреси для %s", ErrDNSResolveFail, host)
	}

	hostLower := strings.ToLower(strings.TrimSuffix(host, "."))
	hostPort := net.JoinHostPort(hostLower, port)
	isPinnedTestTarget := g.AllowedTestTargets != nil && g.AllowedTestTargets[hostPort]

	// Check dynamic blacklist first (always enforced even for test targets!)
	if g.Blacklist != nil {
		rules, err := g.Blacklist.ListBlacklist(ctx)
		if err != nil {
			return nil, fmt.Errorf("помилка перевірки чорного списку: %w", err)
		}
		for _, rule := range rules {
			switch rule.EntryType {
			case "domain":
				if hostLower == rule.Entry || strings.HasSuffix(hostLower, "."+rule.Entry) {
					return nil, fmt.Errorf("%w: домен %s у чорному списку (%s)", ErrBlacklisted, hostLower, rule.Reason)
				}
			case "cidr":
				_, ipNet, err := net.ParseCIDR(rule.Entry)
				if err != nil {
					continue
				}
				for _, ip := range ips {
					if ipNet.Contains(ip) {
						return nil, fmt.Errorf("%w: IP %s відповідає правилу %s", ErrBlacklisted, ip.String(), rule.Entry)
					}
				}
			}
		}
	}

	// Verify EVERY resolved IP against SSRF private/reserved ranges (prevents multi-A record bypass)
	for _, ip := range ips {
		if !isPinnedTestTarget && IsPrivateOrReservedIP(ip) {
			return nil, fmt.Errorf("%w (%s)", ErrSSRFBlocked, ip.String())
		}
	}

	return ips[0], nil
}

// SafeDialContext resolves DNS, checks every IP against SSRF & blacklist policies,
// and opens the TCP connection directly to the verified IP to prevent DNS Rebinding (ADR-001).
func (g *Guard) SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("некоректна адреса призначення %q: %w", addr, err)
	}

	var ips []net.IP
	if parsedIP := net.ParseIP(host); parsedIP != nil {
		ips = []net.IP{parsedIP}
	} else {
		resolver := g.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		ips, err = resolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("%w для %s: %v", ErrDNSResolveFail, host, err)
		}
	}

	selectedIP, err := g.CheckHostAndIPs(ctx, host, port, ips)
	if err != nil {
		return nil, err
	}

	if fn, ok := ctx.Value(ipCallbackKey{}).(func(string, net.IP)); ok && fn != nil {
		fn(host, selectedIP)
	} else if g.OnIPResolved != nil {
		g.OnIPResolved(host, selectedIP)
	}

	targetAddr := net.JoinHostPort(selectedIP.String(), port)
	if g.BaseDialContext != nil {
		return g.BaseDialContext(ctx, network, targetAddr)
	}
	dialer := &net.Dialer{
		Timeout:   g.DialTimeout,
		KeepAlive: 15 * time.Second,
	}
	return dialer.DialContext(ctx, network, targetAddr)
}
