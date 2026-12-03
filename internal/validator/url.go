package validator

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

const (
	MaxURLLength       = 2048
	MinHopsLimit       = 1
	MaxHopsLimit       = 15
	DefaultMaxHops     = 15
	MinTimeoutSec      = 1
	MaxTimeoutSec      = 10
	DefaultTimeoutSec  = 3
	MaxUserAgentLength = 256
	DefaultUserAgent   = "RedirectAnalyzer-SecurityAudit/1.0 (+https://vntu.edu.ua)"
)

var (
	ErrEmptyURL          = errors.New("URL не може бути порожнім")
	ErrURLTooLong        = fmt.Errorf("довжина URL перевищує максимально допустимі %d байт", MaxURLLength)
	ErrInvalidURLFormat  = errors.New("некоректний синтаксис URL")
	ErrUnsupportedScheme = errors.New("дозволені лише схеми http:// та https://")
	ErrMissingHost       = errors.New("URL повинен містити ім'я хоста")
	ErrInvalidControl    = errors.New("вхідний рядок містить заборонені керуючі символи")
	ErrInvalidMaxHops    = fmt.Errorf("ліміт хопів має бути в діапазоні %d..%d", MinHopsLimit, MaxHopsLimit)
	ErrInvalidTimeout    = fmt.Errorf("таймаут має бути в діапазоні %d..%d с", MinTimeoutSec, MaxTimeoutSec)
	ErrInvalidUserAgent  = fmt.Errorf("User-Agent не може перевищувати %d символів або містити переноси рядків", MaxUserAgentLength)
)

// ValidateURL validates an incoming target URL according to FR-01 and Data Catalog rules.
func ValidateURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrEmptyURL
	}
	if len(trimmed) > MaxURLLength {
		return nil, ErrURLTooLong
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return nil, ErrInvalidControl
		}
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURLFormat, err)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, ErrUnsupportedScheme
	}

	if parsed.Hostname() == "" {
		return nil, ErrMissingHost
	}

	if parsed.User != nil {
		return nil, errors.New("вбудовані облікові дані (userinfo) у URL заборонені")
	}

	return parsed, nil
}

// ValidateAnalyzeOptions validates and normalizes max_hops, timeout_sec, and user_agent (FR-06, FR-09, CL-2).
func ValidateAnalyzeOptions(maxHops, timeoutSec int, userAgent string) (int, int, string, error) {
	if maxHops == 0 {
		maxHops = DefaultMaxHops
	} else if maxHops < MinHopsLimit || maxHops > MaxHopsLimit {
		return 0, 0, "", ErrInvalidMaxHops
	}

	if timeoutSec == 0 {
		timeoutSec = DefaultTimeoutSec
	} else if timeoutSec < MinTimeoutSec || timeoutSec > MaxTimeoutSec {
		return 0, 0, "", ErrInvalidTimeout
	}

	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		ua = DefaultUserAgent
	} else {
		if len(ua) > MaxUserAgentLength {
			return 0, 0, "", ErrInvalidUserAgent
		}
		if strings.ContainsAny(ua, "\r\n") {
			return 0, 0, "", ErrInvalidUserAgent
		}
		for _, r := range ua {
			if r < 0x20 || r == 0x7f {
				return 0, 0, "", ErrInvalidUserAgent
			}
		}
	}

	return maxHops, timeoutSec, ua, nil
}

// ValidateBlacklistEntry validates CIDR/IP or domain entry for admin management API (FR-11).
func ValidateBlacklistEntry(entry, entryType string) (string, string, error) {
	e := strings.TrimSpace(strings.ToLower(entry))
	t := strings.TrimSpace(strings.ToLower(entryType))
	if e == "" {
		return "", "", errors.New("значення правила блокування не може бути порожнім")
	}
	if len(e) > 255 {
		return "", "", errors.New("правило блокування занадто довге")
	}

	switch t {
	case "cidr":
		if ip := net.ParseIP(e); ip != nil {
			if ip.To4() != nil {
				e = ip.String() + "/32"
			} else {
				e = ip.String() + "/128"
			}
		}
		if _, _, err := net.ParseCIDR(e); err != nil {
			return "", "", fmt.Errorf("некоректний формат IP/CIDR: %v", err)
		}
		return e, "cidr", nil
	case "domain":
		if strings.ContainsAny(e, " /:\\@?#") || !strings.Contains(e, ".") {
			return "", "", errors.New("некоректне доменне ім'я для чорного списку")
		}
		return e, "domain", nil
	default:
		return "", "", errors.New("entry_type має бути 'cidr' або 'domain'")
	}
}

// NormalizeURL produces a canonical representation used for redirect loop detection (FR-05).
func NormalizeURL(u *url.URL) string {
	clone := *u
	clone.Scheme = strings.ToLower(clone.Scheme)
	host := strings.ToLower(clone.Hostname())
	port := clone.Port()
	if (clone.Scheme == "http" && port == "80") || (clone.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		clone.Host = net.JoinHostPort(host, port)
	} else {
		clone.Host = host
	}
	if clone.Path == "" {
		clone.Path = "/"
	}
	clone.Fragment = ""
	return clone.String()
}
