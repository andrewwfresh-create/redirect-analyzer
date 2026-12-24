package crawler

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"redirect-analyzer/internal/ssrf"
)

type fixedResolver struct {
	hosts map[string][]net.IP
}

func (r *fixedResolver) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	if ips, ok := r.hosts[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, fmt.Errorf("unknown test host %s", host)
}

// newTestEngineWithServer routes synthetic public domain names (resolved to 93.184.216.34)
// to local httptest.Server while keeping real SSRF checks active for private IPs!
func newTestEngineWithServer(t *testing.T, srv *httptest.Server, domains ...string) (*Engine, string) {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse httptest URL: %v", err)
	}
	srvHostPort := u.Host
	records := make(map[string][]net.IP)
	for _, d := range domains {
		records[strings.ToLower(d)] = []net.IP{net.ParseIP("93.184.216.34")}
	}
	guard := &ssrf.Guard{
		Resolver:    &fixedResolver{hosts: records},
		DialTimeout: 2 * time.Second,
		BaseDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, srvHostPort)
		},
	}
	eng := NewEngine(guard)
	if srv.TLS != nil && srv.Certificate() != nil {
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		eng.TLSRootCAs = pool
	}
	return eng, u.Port()
}

func TestEngine_MultiHopRedirectChainAndHeaders(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Step", "1")
		w.Header().Set("Set-Cookie", "sid=supersecret123; Path=/")
		http.Redirect(w, r, "/hop2", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/hop2", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Step", "2")
		http.Redirect(w, r, "/hop3", http.StatusFound)
	})
	mux.HandleFunc("/hop3", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestMock/1.0")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng, port := newTestEngineWithServer(t, srv, "short.test")
	report, err := eng.Trace(context.Background(), fmt.Sprintf("http://short.test:%s/start", port), Options{
		MaxHops:    15,
		HopTimeout: 2 * time.Second,
		UserAgent:  "CustomAgent/2.0",
	})
	if err != nil {
		t.Fatalf("Trace returned error: %v", err)
	}
	if report.Status != "OK" {
		t.Fatalf("status = %s; want OK", report.Status)
	}
	if report.HopCount != 4 {
		t.Fatalf("hop_count = %d; want 4", report.HopCount)
	}
	wantCodes := []int{301, 302, 307, 200}
	for i, code := range wantCodes {
		if report.Hops[i].StatusCode != code {
			t.Fatalf("hop[%d].StatusCode = %d; want %d", i, report.Hops[i].StatusCode, code)
		}
	}
	// Verify Set-Cookie token value was redacted (Table 6.1 / I-1)
	sc := report.Hops[0].Headers["Set-Cookie"]
	if len(sc) == 0 || strings.Contains(sc[0], "supersecret123") || !strings.Contains(sc[0], "[REDACTED]") {
		t.Fatalf("expected redacted Set-Cookie value, got %v", sc)
	}
	if report.Hops[0].ResolvedIP != "93.184.216.34" {
		t.Fatalf("expected resolved IP 93.184.216.34, got %q", report.Hops[0].ResolvedIP)
	}
}

func TestEngine_LoopDetection(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/b", http.StatusFound)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/a", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng, port := newTestEngineWithServer(t, srv, "loop.test")
	report, err := eng.Trace(context.Background(), fmt.Sprintf("http://loop.test:%s/a", port), Options{MaxHops: 15})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Status != "LOOP_DETECTED" {
		t.Fatalf("status = %s; want LOOP_DETECTED", report.Status)
	}
	if report.HopCount != 2 {
		t.Fatalf("hop_count = %d; want 2 (a -> b, loop detected before 2nd visit to a)", report.HopCount)
	}
}

func TestEngine_MaxHopsBoundary(t *testing.T) {
	mux := http.NewServeMux()
	for i := 1; i <= 14; i++ {
		idx := i
		mux.HandleFunc(fmt.Sprintf("/h/%d", idx), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, fmt.Sprintf("/h/%d", idx+1), http.StatusFound)
		})
	}
	mux.HandleFunc("/h/15", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for i := 1; i <= 20; i++ {
		idx := i
		mux.HandleFunc(fmt.Sprintf("/long/%d", idx), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, fmt.Sprintf("/long/%d", idx+1), http.StatusFound)
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng, port := newTestEngineWithServer(t, srv, "chain.test")

	// Boundary L=15 exact: 14 redirects + 1 final 200 OK = 15 hops -> OK
	repOK, err := eng.Trace(context.Background(), fmt.Sprintf("http://chain.test:%s/h/1", port), Options{MaxHops: 15})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if repOK.Status != "OK" || repOK.HopCount != 15 {
		t.Fatalf("boundary 15 hops: got status=%s hops=%d; want OK, 15", repOK.Status, repOK.HopCount)
	}

	// Boundary L+1: 20-redirect chain with default max_hops=15 -> LIMIT_EXCEEDED at 15 hops
	repMax, err := eng.Trace(context.Background(), fmt.Sprintf("http://chain.test:%s/long/1", port), Options{MaxHops: 15})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if repMax.Status != "LIMIT_EXCEEDED" || repMax.HopCount != 15 {
		t.Fatalf("boundary limit 15: got status=%s hops=%d; want LIMIT_EXCEEDED, 15", repMax.Status, repMax.HopCount)
	}

	// Custom user-defined max_hops=5 -> LIMIT_EXCEEDED at 5 hops
	repLimit, err := eng.Trace(context.Background(), fmt.Sprintf("http://chain.test:%s/h/1", port), Options{MaxHops: 5})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if repLimit.Status != "LIMIT_EXCEEDED" || repLimit.HopCount != 5 {
		t.Fatalf("boundary limit 5: got status=%s hops=%d; want LIMIT_EXCEEDED, 5", repLimit.Status, repLimit.HopCount)
	}
}

func TestEngine_MetaRefreshAndBodyLimit(t *testing.T) {
	bigBody := bytes.Repeat([]byte("Z"), 512*1024)
	mux := http.NewServeMux()
	mux.HandleFunc("/meta", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><meta http-equiv="refresh" content="0;url=/big"></head></html>`))
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(bigBody)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng, port := newTestEngineWithServer(t, srv, "meta.test")
	rep, err := eng.Trace(context.Background(), fmt.Sprintf("http://meta.test:%s/meta", port), Options{MaxHops: 10})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rep.Status != "OK" || rep.HopCount != 2 {
		t.Fatalf("got status=%s hops=%d; want OK, 2", rep.Status, rep.HopCount)
	}
	if rep.Hops[0].RedirectType != "meta_refresh" {
		t.Fatalf("expected meta_refresh, got %q", rep.Hops[0].RedirectType)
	}
	if rep.Hops[1].BodyBytesRead != MaxBodyBytes || !rep.Hops[1].BodyTruncated {
		t.Fatalf("expected 256KB cap & truncated=true, got bytes=%d truncated=%v", rep.Hops[1].BodyBytesRead, rep.Hops[1].BodyTruncated)
	}
}

func TestEngine_CrossDomainHeaderStripAndCustomUA(t *testing.T) {
	var host1Auth, host2Auth, host2UA string
	mux := http.NewServeMux()
	mux.HandleFunc("/origin", func(w http.ResponseWriter, r *http.Request) {
		host1Auth = r.Header.Get("Authorization")
		http.Redirect(w, r, fmt.Sprintf("http://other.test:%s/dest", r.URL.Query().Get("p")), http.StatusFound)
	})
	mux.HandleFunc("/dest", func(w http.ResponseWriter, r *http.Request) {
		host2Auth = r.Header.Get("Authorization")
		host2UA = r.UserAgent()
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng, port := newTestEngineWithServer(t, srv, "origin.test", "other.test")
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer secret-token")
	hdr.Set("Cookie", "session=abc")

	_, err := eng.Trace(context.Background(), fmt.Sprintf("http://origin.test:%s/origin?p=%s", port, port), Options{
		UserAgent:     "AuditBot/4.0",
		InitialHeader: hdr,
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if host1Auth != "Bearer secret-token" {
		t.Fatalf("expected Authorization on origin host, got %q", host1Auth)
	}
	if host2Auth != "" {
		t.Fatalf("CWE-200 violation: Authorization leaked to other.test: %q", host2Auth)
	}
	if host2UA != "AuditBot/4.0" {
		t.Fatalf("expected custom User-Agent AuditBot/4.0, got %q", host2UA)
	}
}

func TestEngine_MidChainSSRFBlocked(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/jump", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng, port := newTestEngineWithServer(t, srv, "public-entry.test")
	rep, err := eng.Trace(context.Background(), fmt.Sprintf("http://public-entry.test:%s/jump", port), Options{MaxHops: 10})
	if !errors.Is(err, ssrf.ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on mid-chain metadata redirect, got err=%v", err)
	}
	if rep == nil || rep.Status != "SSRF_BLOCKED" || rep.HopCount != 1 {
		t.Fatalf("expected SSRF_BLOCKED with 1 recorded hop before block, got %+v", rep)
	}
}

func TestEngine_TLSInspectionAndTimeout(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(2 * time.Second)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	eng, port := newTestEngineWithServer(t, tlsSrv, "example.com")
	rep, err := eng.Trace(context.Background(), fmt.Sprintf("https://example.com:%s/ok", port), Options{HopTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("TLS trace failed: %v", err)
	}
	if rep.Hops[0].TLS == nil || rep.Hops[0].TLS.Version == "" || !rep.Hops[0].TLS.Valid {
		t.Fatalf("expected populated verified TLS metadata (FR-08), got %+v", rep.Hops[0].TLS)
	}

	// Regression G402 (Lab 11): default Engine without trusted CA must reject untrusted self-signed TLS cert
	strictEng, _ := newTestEngineWithServer(t, tlsSrv, "example.com")
	strictEng.TLSRootCAs = nil
	if _, err := strictEng.Trace(context.Background(), fmt.Sprintf("https://example.com:%s/ok", port), Options{HopTimeout: 2 * time.Second}); err == nil {
		t.Fatal("regression G402: expected TLS verification error for untrusted self-signed cert")
	}

	// Timeout test (NFR-02)
	repTimeout, err := eng.Trace(context.Background(), fmt.Sprintf("https://example.com:%s/slow", port), Options{HopTimeout: 150 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got err=%v", err)
	}
	if repTimeout.Status != "TIMEOUT" {
		t.Fatalf("expected status TIMEOUT, got %s", repTimeout.Status)
	}
}

func TestEngine_HTTPDowngradeAndMissingLocation(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/noloc" {
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()
	httpU, _ := url.Parse(httpSrv.URL)

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("http://plain.test:%s/landing", httpU.Port()), http.StatusFound)
	}))
	defer tlsSrv.Close()
	tlsU, _ := url.Parse(tlsSrv.URL)

	guard := &ssrf.Guard{
		Resolver: &fixedResolver{hosts: map[string][]net.IP{
			"example.com": {net.ParseIP("93.184.216.34")},
			"plain.test":  {net.ParseIP("93.184.216.35")},
		}},
		DialTimeout: 2 * time.Second,
		BaseDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "93.184.216.34:") {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, tlsU.Host)
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, httpU.Host)
		},
	}
	eng := NewEngine(guard)
	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	eng.TLSRootCAs = pool

	// HTTPS -> HTTP downgrade warning (T-1)
	rep, err := eng.Trace(context.Background(), fmt.Sprintf("https://example.com:%s/start", tlsU.Port()), Options{MaxHops: 5})
	if err != nil {
		t.Fatalf("downgrade trace err: %v", err)
	}
	if rep.Status != "OK" || len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "HTTP Downgrade") {
		t.Fatalf("expected HTTP Downgrade warning (T-1), got warnings=%v", rep.Warnings)
	}
	if len(rep.Hops) < 2 || !strings.Contains(rep.Hops[0].Explanation, "302 Found") || !strings.Contains(rep.Hops[0].Explanation, "пониження протоколу HTTPS -> HTTP") {
		t.Fatalf("expected Ukrainian transition explanation with downgrade note, got %q", rep.Hops[0].Explanation)
	}
	if !strings.Contains(rep.Hops[1].Explanation, "успішна кінцева відповідь") {
		t.Fatalf("expected terminal hop explanation, got %q", rep.Hops[1].Explanation)
	}

	// 302 without Location header handled gracefully
	repNoLoc, err := eng.Trace(context.Background(), fmt.Sprintf("http://plain.test:%s/noloc", httpU.Port()), Options{MaxHops: 5})
	if err != nil || repNoLoc.Status != "OK" || repNoLoc.HopCount != 1 {
		t.Fatalf("expected graceful stop on 302 without Location, got status=%s hops=%d err=%v", repNoLoc.Status, repNoLoc.HopCount, err)
	}
}

func TestExplainHop_AllRedirectAndTerminalCodes(t *testing.T) {
	uHTTP, _ := url.Parse("http://a.test/start")
	uHTTPS, _ := url.Parse("https://b.test/end")
	uSame, _ := url.Parse("http://a.test/next")

	cases := []struct {
		code  int
		rtype string
		curr  *url.URL
		next  *url.URL
		want  string
	}{
		{http.StatusMovedPermanently, "http_3xx", uHTTP, uHTTPS, "підвищення захисту HTTP -> HTTPS"},
		{http.StatusSeeOther, "http_3xx", uHTTP, uSame, "внутрішньодоменний перехід"},
		{http.StatusTemporaryRedirect, "http_3xx", uHTTPS, uHTTP, "пониження протоколу HTTPS -> HTTP"},
		{http.StatusPermanentRedirect, "http_3xx", uHTTP, uSame, "308 Permanent Redirect"},
		{http.StatusOK, "meta_refresh", uHTTP, uHTTPS, "HTML meta-refresh"},
		{http.StatusNotFound, "", uHTTP, nil, "помилка клієнта"},
		{http.StatusBadGateway, "", uHTTP, nil, "помилка цільового сервера"},
	}
	for _, tc := range cases {
		got := explainHop(tc.code, tc.rtype, tc.curr, tc.next)
		if !strings.Contains(got, tc.want) {
			t.Errorf("explainHop(%d, %q) = %q, want substring %q", tc.code, tc.rtype, got, tc.want)
		}
	}
}

// BenchmarkSingleHopProcessing verifies NFR-01 (<25 ms internal hop processing overhead).
func BenchmarkSingleHopProcessing(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "BenchTarget/1.0")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	guard := &ssrf.Guard{
		Resolver: &fixedResolver{hosts: map[string][]net.IP{
			"bench.test": {net.ParseIP("93.184.216.34")},
		}},
		DialTimeout: 2 * time.Second,
		BaseDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, u.Host)
		},
	}
	eng := NewEngine(guard)
	target := fmt.Sprintf("http://bench.test:%s/", u.Port())

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := eng.Trace(context.Background(), target, Options{MaxHops: 5, HopTimeout: 2 * time.Second})
		if err != nil || rep.Status != "OK" {
			b.Fatalf("bench iteration failed: err=%v status=%v", err, rep)
		}
	}
}
