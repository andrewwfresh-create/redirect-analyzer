package crawler

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"redirect-analyzer/internal/models"
	"redirect-analyzer/internal/ssrf"
	"redirect-analyzer/internal/validator"
)

const (
	MaxBodyBytes    int64 = 256 * 1024 // 256 KB per NFR-04 / D-2
	MaxChainTimeout       = 15 * time.Second
)

var (
	metaRefreshTagRe = regexp.MustCompile(`(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*>`)
	metaContentRe    = regexp.MustCompile(`(?is)content\s*=\s*["']([^"']+)["']`)
	metaURLRe        = regexp.MustCompile(`(?is)url\s*=\s*['"]?([^'";\s>]+)['"]?`)
)

// Options configures a single redirect trace execution.
type Options struct {
	MaxHops       int
	HopTimeout    time.Duration
	ChainTimeout  time.Duration
	UserAgent     string
	InitialHeader http.Header // Optional test headers (stripped on cross-domain redirects per I-1)
}

// Engine executes safe step-by-step HTTP redirect tracing (FR-02..FR-09, NFR-01..NFR-04).
type Engine struct {
	Guard *ssrf.Guard
	// TLSRootCAs allows injecting a test CA pool for local httptest.NewTLSServer without
	// disabling certificate verification (remediates Lab 11 SAST gosec G402 / CWE-295).
	TLSRootCAs *x509.CertPool

	trOnce    sync.Once
	transport *http.Transport
}

// NewEngine creates a RedirectEngine backed by the provided SSRFGuard with strict TLS verification.
func NewEngine(guard *ssrf.Guard) *Engine {
	return &Engine{
		Guard: guard,
	}
}

func (e *Engine) getTransport() *http.Transport {
	e.trOnce.Do(func() {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    e.TLSRootCAs,
		}
		e.transport = &http.Transport{
			DialContext:         e.Guard.SafeDialContext,
			TLSHandshakeTimeout: 3 * time.Second,
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     15 * time.Second,
			DisableKeepAlives:   false,
			TLSClientConfig:     tlsCfg,
		}
	})
	return e.transport
}

// CloseIdleConnections drops pooled idle sockets (called when dynamic blacklist rules change).
func (e *Engine) CloseIdleConnections() {
	if e.transport != nil {
		e.transport.CloseIdleConnections()
	}
}

// Trace executes step-by-step redirect tracking for startURL.
func (e *Engine) Trace(ctx context.Context, startURL string, opts Options) (*models.ScanReport, error) {
	startedAt := time.Now()

	parsedStart, err := validator.ValidateURL(startURL)
	if err != nil {
		return nil, err
	}

	maxHops := opts.MaxHops
	if maxHops <= 0 || maxHops > validator.MaxHopsLimit {
		maxHops = validator.DefaultMaxHops
	}
	hopTimeout := opts.HopTimeout
	if hopTimeout <= 0 || hopTimeout > 10*time.Second {
		hopTimeout = 3 * time.Second
	}
	chainTimeout := opts.ChainTimeout
	if chainTimeout <= 0 || chainTimeout > MaxChainTimeout {
		chainTimeout = MaxChainTimeout
	}
	userAgent := opts.UserAgent
	if userAgent == "" {
		userAgent = validator.DefaultUserAgent
	}

	chainCtx, cancelChain := context.WithTimeout(ctx, chainTimeout)
	defer cancelChain()

	report := &models.ScanReport{
		TargetURL: parsedStart.String(),
		FinalURL:  parsedStart.String(),
		Status:    "OK",
		Hops:      make([]models.HopInfo, 0, 4),
		CreatedAt: startedAt.UTC(),
	}

	var ipMu sync.Mutex
	var lastResolvedIP string

	// Reuse pooled transport (fixes DEF-03 ephemeral TCP port exhaustion under 50 VUs)
	client := &http.Client{
		Transport: e.getTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	visited := make(map[string]bool)
	currentURL := parsedStart
	prevHost := strings.ToLower(parsedStart.Hostname())
	prevScheme := strings.ToLower(parsedStart.Scheme)

	for hopIdx := 1; hopIdx <= maxHops; hopIdx++ {
		norm := validator.NormalizeURL(currentURL)
		if visited[norm] {
			report.Status = "LOOP_DETECTED"
			report.StatusMessage = fmt.Sprintf("Redirect Loop Detected: повторне звернення до %s", norm)
			report.FinalURL = currentURL.String()
			report.HopCount = len(report.Hops)
			report.TotalDurationMs = time.Since(startedAt).Milliseconds()
			return report, nil
		}
		visited[norm] = true

		ipMu.Lock()
		lastResolvedIP = ""
		ipMu.Unlock()

		hopCtx, cancelHop := context.WithTimeout(chainCtx, hopTimeout)
		hopCtx = ssrf.WithIPCallback(hopCtx, func(_ string, ip net.IP) {
			ipMu.Lock()
			lastResolvedIP = ip.String()
			ipMu.Unlock()
		})
		hopCtx = httptrace.WithClientTrace(hopCtx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				if info.Conn != nil && info.Conn.RemoteAddr() != nil {
					if h, _, err := net.SplitHostPort(info.Conn.RemoteAddr().String()); err == nil {
						ipMu.Lock()
						if lastResolvedIP == "" {
							lastResolvedIP = h
						}
						ipMu.Unlock()
					}
				}
			},
		})
		req, err := http.NewRequestWithContext(hopCtx, http.MethodGet, currentURL.String(), nil)
		if err != nil {
			cancelHop()
			report.Status = "ERROR"
			report.StatusMessage = err.Error()
			report.FinalURL = currentURL.String()
			report.HopCount = len(report.Hops)
			report.TotalDurationMs = time.Since(startedAt).Milliseconds()
			return report, err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")

		// Apply optional initial headers ONLY on same-origin host; strip Authorization & Cookie cross-domain (I-1 / CWE-200)
		currHost := strings.ToLower(currentURL.Hostname())
		if opts.InitialHeader != nil {
			for k, vals := range opts.InitialHeader {
				lowerK := strings.ToLower(k)
				if currHost != prevHost && (lowerK == "authorization" || lowerK == "cookie") {
					continue
				}
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
		}

		hopStart := time.Now()
		resp, err := client.Do(req)
		hopDuration := time.Since(hopStart).Milliseconds()

		ipMu.Lock()
		resolvedIP := lastResolvedIP
		ipMu.Unlock()

		if err != nil {
			cancelHop()
			report.FinalURL = currentURL.String()
			report.HopCount = len(report.Hops)
			report.TotalDurationMs = time.Since(startedAt).Milliseconds()

			switch {
			case errors.Is(err, ssrf.ErrSSRFBlocked):
				report.Status = "SSRF_BLOCKED"
				report.StatusMessage = err.Error()
				return report, ssrf.ErrSSRFBlocked
			case errors.Is(err, ssrf.ErrBlacklisted):
				report.Status = "BLACKLISTED"
				report.StatusMessage = err.Error()
				return report, ssrf.ErrBlacklisted
			case errors.Is(err, context.DeadlineExceeded) || errors.Is(chainCtx.Err(), context.DeadlineExceeded) || errors.Is(hopCtx.Err(), context.DeadlineExceeded):
				report.Status = "TIMEOUT"
				report.StatusMessage = "Перевищено таймаут очікування відповіді цільового сервера"
				return report, context.DeadlineExceeded
			default:
				report.Status = "ERROR"
				report.StatusMessage = err.Error()
				return report, err
			}
		}

		// Read at most MaxBodyBytes + 1 to detect truncation while enforcing 256 KB RAM limit (NFR-04 / D-2)
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
		_ = resp.Body.Close()
		cancelHop()

		truncated := false
		if int64(len(bodyBytes)) > MaxBodyBytes {
			truncated = true
			bodyBytes = bodyBytes[:MaxBodyBytes]
		}

		var hopWarnings []string
		if readErr != nil {
			hopWarnings = append(hopWarnings, fmt.Sprintf("Помилка читання тіла відповіді: %v", readErr))
		}
		if truncated {
			hopWarnings = append(hopWarnings, "Тіло відповіді обрізано на межі 256 КБ (NFR-04)")
		}
		if strings.ToLower(currentURL.Scheme) == "http" {
			hopWarnings = append(hopWarnings, "HTTP Warning: нешифрований транспорт")
			if hopIdx > 1 && prevScheme == "https" {
				hopWarnings = append(hopWarnings, "HTTP Downgrade Detected: перехід з HTTPS на HTTP (T-1)")
				report.Warnings = append(report.Warnings, fmt.Sprintf("Крок %d: виявлено HTTP Downgrade (%s -> %s)", hopIdx, prevScheme, currentURL.Scheme))
			}
		}

		// Check Set-Cookie flags for security warnings
		for _, sc := range resp.Header.Values("Set-Cookie") {
			lowerSC := strings.ToLower(sc)
			if !strings.Contains(lowerSC, "httponly") || (currentURL.Scheme == "https" && !strings.Contains(lowerSC, "secure")) {
				hopWarnings = append(hopWarnings, "Set-Cookie без захисних прапорців Secure/HttpOnly")
				break
			}
		}

		hop := models.HopInfo{
			HopIndex:       hopIdx,
			URL:            currentURL.String(),
			ResolvedIP:     resolvedIP,
			StatusCode:     resp.StatusCode,
			StatusText:     resp.Status,
			Headers:        SanitizeHeaders(resp.Header),
			TLS:            extractTLSInfo(resp.TLS),
			ResponseTimeMs: hopDuration,
			BodyBytesRead:  int64(len(bodyBytes)),
			BodyTruncated:  truncated,
			Warnings:       hopWarnings,
		}

		// Case 1: Standard HTTP 3xx redirect (301, 302, 303, 307, 308)
		if isRedirectStatus(resp.StatusCode) {
			loc := strings.TrimSpace(resp.Header.Get("Location"))
			if loc == "" {
				hop.Warnings = append(hop.Warnings, "Статус 3xx без обов'язкового заголовка Location")
				hop.Explanation = explainHop(resp.StatusCode, "", currentURL, nil)
				report.Hops = append(report.Hops, hop)
				report.Status = "OK"
				report.FinalURL = currentURL.String()
				break
			}
			hop.RedirectType = "http_3xx"
			hop.Location = loc

			nextRaw, err := url.Parse(loc)
			if err != nil {
				hop.Explanation = explainHop(resp.StatusCode, "http_3xx", currentURL, nil)
				report.Hops = append(report.Hops, hop)
				report.Status = "ERROR"
				report.StatusMessage = fmt.Sprintf("Некоректний заголовок Location: %v", err)
				report.FinalURL = currentURL.String()
				break
			}
			resolvedNext := currentURL.ResolveReference(nextRaw)
			hop.Explanation = explainHop(resp.StatusCode, "http_3xx", currentURL, resolvedNext)
			report.Hops = append(report.Hops, hop)

			if _, err := validator.ValidateURL(resolvedNext.String()); err != nil {
				report.Status = "ERROR"
				report.StatusMessage = fmt.Sprintf("Заборонена ціль перенаправлення: %v", err)
				report.FinalURL = resolvedNext.String()
				break
			}

			if hopIdx == maxHops {
				report.Status = "LIMIT_EXCEEDED"
				report.StatusMessage = fmt.Sprintf("Max Redirects Limit Exceeded: досягнуто ліміт %d хопів", maxHops)
				report.FinalURL = resolvedNext.String()
				break
			}

			prevScheme = strings.ToLower(currentURL.Scheme)
			prevHost = currHost
			currentURL = resolvedNext
			continue
		}

		// Case 2: Client-side HTML <meta http-equiv="refresh"> (CL-1)
		if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
			if metaTarget := ExtractMetaRefreshURL(string(bodyBytes)); metaTarget != "" {
				hop.RedirectType = "meta_refresh"
				hop.Location = metaTarget

				nextRaw, err := url.Parse(metaTarget)
				if err != nil {
					hop.Explanation = explainHop(resp.StatusCode, "meta_refresh", currentURL, nil)
					report.Hops = append(report.Hops, hop)
					report.Status = "ERROR"
					report.StatusMessage = fmt.Sprintf("Некоректний URL у meta-refresh: %v", err)
					report.FinalURL = currentURL.String()
					break
				}
				resolvedNext := currentURL.ResolveReference(nextRaw)
				hop.Explanation = explainHop(resp.StatusCode, "meta_refresh", currentURL, resolvedNext)
				report.Hops = append(report.Hops, hop)

				if _, err := validator.ValidateURL(resolvedNext.String()); err != nil {
					report.Status = "ERROR"
					report.StatusMessage = fmt.Sprintf("Заборонена ціль meta-refresh: %v", err)
					report.FinalURL = resolvedNext.String()
					break
				}

				if hopIdx == maxHops {
					report.Status = "LIMIT_EXCEEDED"
					report.StatusMessage = fmt.Sprintf("Max Redirects Limit Exceeded: досягнуто ліміт %d хопів", maxHops)
					report.FinalURL = resolvedNext.String()
					break
				}

				prevScheme = strings.ToLower(currentURL.Scheme)
				prevHost = currHost
				currentURL = resolvedNext
				continue
			}
		}

		// Terminal response reached (2xx, 4xx, 5xx)
		hop.Explanation = explainHop(resp.StatusCode, "", currentURL, nil)
		report.Hops = append(report.Hops, hop)
		report.FinalURL = currentURL.String()
		break
	}

	report.HopCount = len(report.Hops)
	report.TotalDurationMs = time.Since(startedAt).Milliseconds()
	return report, nil
}

// SanitizeHeaders clones HTTP headers and redacts sensitive values (Authorization, Cookie, Set-Cookie values) per Table 6.1 & I-1.
func SanitizeHeaders(hdr http.Header) map[string][]string {
	out := make(map[string][]string, len(hdr))
	for k, vals := range hdr {
		lower := strings.ToLower(k)
		if lower == "authorization" || lower == "cookie" {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		if lower == "set-cookie" {
			redacted := make([]string, 0, len(vals))
			for _, v := range vals {
				redacted = append(redacted, redactSetCookie(v))
			}
			out[k] = redacted
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func redactSetCookie(raw string) string {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return "[REDACTED]"
	}
	kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	if len(kv) == 2 {
		parts[0] = kv[0] + "=[REDACTED]"
	} else {
		parts[0] = "[REDACTED]"
	}
	return strings.Join(parts, ";")
}

// ExtractMetaRefreshURL parses a simple <meta http-equiv="refresh" content="0;url=..."> tag (CL-1).
func ExtractMetaRefreshURL(htmlBody string) string {
	tag := metaRefreshTagRe.FindString(htmlBody)
	if tag == "" {
		return ""
	}
	contentMatch := metaContentRe.FindStringSubmatch(tag)
	if len(contentMatch) < 2 {
		return ""
	}
	urlMatch := metaURLRe.FindStringSubmatch(contentMatch[1])
	if len(urlMatch) < 2 {
		return ""
	}
	return strings.TrimSpace(urlMatch[1])
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// explainHop produces a clear human-readable Ukrainian explanation of the HTTP transition semantics (Topic #36).
func explainHop(code int, redirectType string, currURL, nextURL *url.URL) string {
	var base string
	if redirectType == "meta_refresh" {
		base = "HTML meta-refresh: клієнтське перенаправлення через тег <meta http-equiv=\"refresh\">"
	} else {
		switch code {
		case http.StatusMovedPermanently:
			base = "301 Moved Permanently: постійне перенаправлення (кешується клієнтом)"
		case http.StatusFound:
			base = "302 Found: тимчасове перенаправлення"
		case http.StatusSeeOther:
			base = "303 See Other: перехід на інший ресурс методом GET"
		case http.StatusTemporaryRedirect:
			base = "307 Temporary Redirect: тимчасове перенаправлення зі збереженням HTTP-методу"
		case http.StatusPermanentRedirect:
			base = "308 Permanent Redirect: постійне перенаправлення зі збереженням HTTP-методу"
		default:
			switch {
			case code >= 200 && code <= 299:
				return fmt.Sprintf("%d: успішна кінцева відповідь ланцюжка перенаправлень", code)
			case code >= 400 && code <= 499:
				return fmt.Sprintf("%d: помилка клієнта на кінцевому вузлі", code)
			case code >= 500 && code <= 599:
				return fmt.Sprintf("%d: помилка цільового сервера на кінцевому вузлі", code)
			default:
				return fmt.Sprintf("HTTP %d: завершення трасування", code)
			}
		}
	}

	if currURL == nil || nextURL == nil {
		return base
	}

	var notes []string
	currHost := strings.ToLower(currURL.Hostname())
	nextHost := strings.ToLower(nextURL.Hostname())
	if currHost != nextHost {
		notes = append(notes, fmt.Sprintf("міждоменний перехід %s -> %s", currHost, nextHost))
	} else {
		notes = append(notes, "внутрішньодоменний перехід")
	}

	currScheme := strings.ToLower(currURL.Scheme)
	nextScheme := strings.ToLower(nextURL.Scheme)
	if currScheme == "http" && nextScheme == "https" {
		notes = append(notes, "підвищення захисту HTTP -> HTTPS")
	} else if currScheme == "https" && nextScheme == "http" {
		notes = append(notes, "пониження протоколу HTTPS -> HTTP (ризик MitM)")
	}

	return base + " (" + strings.Join(notes, "; ") + ")"
}

func extractTLSInfo(state *tls.ConnectionState) *models.TLSInfo {
	if state == nil {
		return nil
	}
	info := &models.TLSInfo{
		Version: tlsVersionName(state.Version),
		Valid:   len(state.VerifiedChains) > 0,
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.Issuer = cert.Issuer.CommonName
		if info.Issuer == "" {
			info.Issuer = cert.Issuer.String()
		}
		info.Subject = cert.Subject.CommonName
		if info.Subject == "" {
			info.Subject = cert.Subject.String()
		}
		info.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
		info.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		info.DNSNames = cert.DNSNames
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			info.Valid = false
			info.VerifyError = "сертифікат прострочений або ще не набув чинності"
		}
	}
	return info
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
