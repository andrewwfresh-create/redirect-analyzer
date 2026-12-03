package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"redirect-analyzer/internal/auth"
	"redirect-analyzer/internal/crawler"
	"redirect-analyzer/internal/models"
	"redirect-analyzer/internal/ssrf"
	"redirect-analyzer/internal/storage"
)

type mockHostResolver struct {
	hosts map[string][]net.IP
}

func (r *mockHostResolver) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	if ips, ok := r.hosts[host]; ok {
		return ips, nil
	}
	return nil, fmt.Errorf("unknown host %s", host)
}

type testEnv struct {
	srv      *Server
	handler  http.Handler
	store    *storage.Store
	mockURL  string
	mockPort string
	user1Tok string
	user2Tok string
	adminTok string
}

func setupIntegrationEnv(t *testing.T) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "integration.db")
	st, err := storage.Open(dbPath, "integration-salt")
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	authSvc := auth.NewService(st)
	ctx := context.Background()
	_, _ = authSvc.Register(ctx, "user1", "UserPass123!", "user")
	_, _ = authSvc.Register(ctx, "user2", "User2Pass123!", "user")
	_, _ = authSvc.Register(ctx, "admin1", "AdminPass123!", "admin")

	mockMux := http.NewServeMux()
	mockMux.HandleFunc("/chain/1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/chain/2", http.StatusMovedPermanently)
	})
	mockMux.HandleFunc("/chain/2", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/chain/3", http.StatusFound)
	})
	mockMux.HandleFunc("/chain/3", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/chain/4", http.StatusSeeOther)
	})
	mockMux.HandleFunc("/chain/4", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/chain/5", http.StatusTemporaryRedirect)
	})
	mockMux.HandleFunc("/chain/5", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusPermanentRedirect)
	})
	mockMux.HandleFunc("/final", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "MockOrigin/1.0")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("final-destination"))
	})
	mockMux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	})
	mockSrv := httptest.NewServer(mockMux)
	t.Cleanup(mockSrv.Close)

	mu, _ := url.Parse(mockSrv.URL)
	guard := &ssrf.Guard{
		Resolver: &mockHostResolver{hosts: map[string][]net.IP{
			"mock.public.test": {net.ParseIP("93.184.216.34")},
		}},
		Blacklist:   st,
		DialTimeout: 2 * time.Second,
		BaseDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, mu.Host)
		},
	}

	eng := crawler.NewEngine(guard)
	apiSrv := NewServer(st, authSvc, eng, "", "")
	apiSrv.RateLimit = 0 // disable minute quota for parallel integration tests
	h := apiSrv.Handler()

	login := func(u, p string) string {
		body, _ := json.Marshal(map[string]string{"username": u, "password": p})
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login(%s) status=%d body=%s", u, rec.Code, rec.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Token
	}

	return &testEnv{
		srv:      apiSrv,
		handler:  h,
		store:    st,
		mockURL:  fmt.Sprintf("http://mock.public.test:%s", mu.Port()),
		mockPort: mu.Port(),
		user1Tok: login("user1", "UserPass123!"),
		user2Tok: login("user2", "User2Pass123!"),
		adminTok: login("admin1", "AdminPass123!"),
	}
}

func (e *testEnv) doJSON(method, path, token string, payload any) *httptest.ResponseRecorder {
	var body io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		body = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, body)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestIntegration_AnalyzeFiveHopChainAndHistory(t *testing.T) {
	env := setupIntegrationEnv(t)

	rec := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{
		URL:        env.mockURL + "/chain/1",
		MaxHops:    15,
		TimeoutSec: 3,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var rep models.ScanReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.Status != "OK" || rep.HopCount != 6 {
		t.Fatalf("expected OK & 6 hops (5 redirects + final), got status=%s hops=%d", rep.Status, rep.HopCount)
	}

	// Verify user1 history contains the scan, while user2 history is empty
	hist1 := env.doJSON(http.MethodGet, "/api/history", env.user1Tok, nil)
	if hist1.Code != http.StatusOK {
		t.Fatalf("history1 status=%d", hist1.Code)
	}
	var h1 struct {
		Items []models.ScanSummary `json:"items"`
	}
	_ = json.Unmarshal(hist1.Body.Bytes(), &h1)
	if len(h1.Items) != 1 || h1.Items[0].ID != rep.ID {
		t.Fatalf("expected 1 scan in user1 history, got %+v", h1.Items)
	}

	hist2 := env.doJSON(http.MethodGet, "/api/history", env.user2Tok, nil)
	var h2 struct {
		Items []models.ScanSummary `json:"items"`
	}
	_ = json.Unmarshal(hist2.Body.Bytes(), &h2)
	if len(h2.Items) != 0 {
		t.Fatalf("user2 should see 0 scans in own history, got %d", len(h2.Items))
	}
}

func TestIntegration_SSRFBlockedAndAudited(t *testing.T) {
	env := setupIntegrationEnv(t)

	for _, target := range []string{
		"http://127.0.0.1:8080/health",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal",
	} {
		rec := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{URL: target})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("SSRF target %s returned %d; want 403 Forbidden", target, rec.Code)
		}
	}

	// Verify admin audit log captured SECURITY_ALERT: SSRF_ATTEMPT_BLOCKED
	auditRec := env.doJSON(http.MethodGet, "/api/admin/audit", env.adminTok, nil)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("admin audit status=%d", auditRec.Code)
	}
	var auditResp struct {
		Items []models.AuditLog `json:"items"`
	}
	_ = json.Unmarshal(auditRec.Body.Bytes(), &auditResp)
	found := 0
	for _, entry := range auditResp.Items {
		if entry.ResultStatus == "SECURITY_ALERT: SSRF_ATTEMPT_BLOCKED" {
			found++
		}
	}
	if found < 3 {
		t.Fatalf("expected at least 3 SSRF audit alerts, got %d", found)
	}
}

func TestIntegration_ValidationErrorsAndTimeout(t *testing.T) {
	env := setupIntegrationEnv(t)

	// Invalid scheme -> 400
	r400 := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{URL: "ftp://example.org/file"})
	if r400.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", r400.Code)
	}

	// Invalid max_hops -> 422
	r422 := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{URL: env.mockURL + "/final", MaxHops: 25})
	if r422.Code != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d", r422.Code)
	}

	// Timeout -> 408
	r408 := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{URL: env.mockURL + "/slow", TimeoutSec: 1})
	if r408.Code != http.StatusRequestTimeout {
		t.Fatalf("want 408, got %d: %s", r408.Code, r408.Body.String())
	}
}

func TestIntegration_BlacklistLifecycleAndRBAC(t *testing.T) {
	env := setupIntegrationEnv(t)

	// Unauthenticated -> 401
	if rec := env.doJSON(http.MethodGet, "/api/history", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 unauthenticated, got %d", rec.Code)
	}

	// Regular user accessing admin API -> 403
	for _, ep := range []struct{ m, p string }{
		{http.MethodGet, "/api/admin/audit"},
		{http.MethodGet, "/api/admin/blacklist"},
		{http.MethodGet, "/api/admin/history"},
		{http.MethodPost, "/api/admin/blacklist"},
	} {
		rec := env.doJSON(ep.m, ep.p, env.user1Tok, map[string]string{"entry": "93.184.216.0/24", "entry_type": "cidr"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("regular user %s %s got %d; want 403", ep.m, ep.p, rec.Code)
		}
	}

	// Admin creates dynamic CIDR block covering 93.184.216.34
	addRec := env.doJSON(http.MethodPost, "/api/admin/blacklist", env.adminTok, map[string]string{
		"entry":      "93.184.216.0/24",
		"entry_type": "cidr",
		"reason":     "integration test policy",
	})
	if addRec.Code != http.StatusCreated {
		t.Fatalf("blacklist create status=%d body=%s", addRec.Code, addRec.Body.String())
	}
	var rule models.BlacklistRule
	_ = json.Unmarshal(addRec.Body.Bytes(), &rule)

	// Duplicate returns 409 Conflict
	dupRec := env.doJSON(http.MethodPost, "/api/admin/blacklist", env.adminTok, map[string]string{
		"entry":      "93.184.216.0/24",
		"entry_type": "cidr",
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate, got %d", dupRec.Code)
	}

	// Now user1 analyze of mock.public.test MUST be blocked (403 BLACKLISTED)
	blkRec := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{URL: env.mockURL + "/final"})
	if blkRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 BLACKLISTED, got %d: %s", blkRec.Code, blkRec.Body.String())
	}

	// Admin deletes rule -> analyze succeeds again
	delRec := env.doJSON(http.MethodDelete, fmt.Sprintf("/api/admin/blacklist/%d", rule.ID), env.adminTok, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete blacklist status=%d", delRec.Code)
	}
	okRec := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{URL: env.mockURL + "/final"})
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK after rule removal, got %d", okRec.Code)
	}
}

func TestIntegration_Concurrent50Requests(t *testing.T) {
	env := setupIntegrationEnv(t)

	const workers = 50
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{
				URL: env.mockURL + "/chain/1",
			})
			if rec.Code != http.StatusOK {
				errs <- fmt.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent request failed: %v", err)
	}
}

func TestIntegration_HealthAuthSessionExportAndAdminViews(t *testing.T) {
	env := setupIntegrationEnv(t)

	// Health endpoint
	hRec := env.doJSON(http.MethodGet, "/health", "", nil)
	if hRec.Code != http.StatusOK {
		t.Fatalf("/health got %d; want 200", hRec.Code)
	}

	// Auth /me returns current user profile
	meRec := env.doJSON(http.MethodGet, "/api/auth/me", env.user1Tok, nil)
	if meRec.Code != http.StatusOK || !bytes.Contains(meRec.Body.Bytes(), []byte(`"user1"`)) {
		t.Fatalf("/api/auth/me failed: %d %s", meRec.Code, meRec.Body.String())
	}

	// Create scan then export detail by ID (FR-10)
	anRec := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{URL: env.mockURL + "/final"})
	var rep models.ScanReport
	_ = json.Unmarshal(anRec.Body.Bytes(), &rep)

	detRec := env.doJSON(http.MethodGet, fmt.Sprintf("/api/history/%d", rep.ID), env.user1Tok, nil)
	if detRec.Code != http.StatusOK {
		t.Fatalf("GET /api/history/%d got %d", rep.ID, detRec.Code)
	}
	notFoundRec := env.doJSON(http.MethodGet, "/api/history/99999", env.user1Tok, nil)
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown scan ID, got %d", notFoundRec.Code)
	}
	badIDRec := env.doJSON(http.MethodGet, "/api/history/abc", env.user1Tok, nil)
	if badIDRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-numeric scan ID, got %d", badIDRec.Code)
	}

	// Admin blacklist list & full admin history (FR-11, FR-12)
	blList := env.doJSON(http.MethodGet, "/api/admin/blacklist", env.adminTok, nil)
	if blList.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/blacklist got %d", blList.Code)
	}
	allHist := env.doJSON(http.MethodGet, "/api/admin/history", env.adminTok, nil)
	if allHist.Code != http.StatusOK || !bytes.Contains(allHist.Body.Bytes(), []byte(`"user1"`)) {
		t.Fatalf("GET /api/admin/history got %d %s", allHist.Code, allHist.Body.String())
	}

	// Rate limiting enforcement (Table 3.1: per-user quota)
	env.srv.RateLimit = 2
	for i := 0; i < 2; i++ {
		r := env.doJSON(http.MethodPost, "/api/analyze", env.user2Tok, models.AnalyzeRequest{URL: env.mockURL + "/final"})
		if r.Code != http.StatusOK {
			t.Fatalf("rate-limit allowed call %d got %d", i+1, r.Code)
		}
	}
	rlRec := env.doJSON(http.MethodPost, "/api/analyze", env.user2Tok, models.AnalyzeRequest{URL: env.mockURL + "/final"})
	if rlRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on quota exceed, got %d", rlRec.Code)
	}

	// Logout invalidates token
	loRec := env.doJSON(http.MethodPost, "/api/auth/logout", env.user2Tok, nil)
	if loRec.Code != http.StatusOK {
		t.Fatalf("logout got %d", loRec.Code)
	}
	afterLo := env.doJSON(http.MethodGet, "/api/auth/me", env.user2Tok, nil)
	if afterLo.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", afterLo.Code)
	}
}

func TestIntegration_StaticFrontendServedRegressionDEF01(t *testing.T) {
	env := setupIntegrationEnv(t)
	env.srv.StaticDir = filepath.Join("..", "..", "web")
	env.srv.OpenAPIPath = filepath.Join("..", "..", "api", "openapi.yaml")
	h := env.srv.Handler()

	for _, path := range []string{"/", "/static/app.js", "/static/graph_logic.js", "/static/styles.css", "/api/openapi.yaml"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("regression DEF-01: GET %s returned %d; want 200 OK", path, rec.Code)
		}
	}
}
