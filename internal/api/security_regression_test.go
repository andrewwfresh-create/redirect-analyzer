package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"redirect-analyzer/internal/models"
)

// TestSecurityRegression_IDORHistoryDetailBlocked verifies Lab 11 DAST-M01 fix (CWE-639 / BOLA).
func TestSecurityRegression_IDORHistoryDetailBlocked(t *testing.T) {
	env := setupIntegrationEnv(t)

	// user1 creates a scan
	anRec := env.doJSON(http.MethodPost, "/api/analyze", env.user1Tok, models.AnalyzeRequest{
		URL: env.mockURL + "/final",
	})
	if anRec.Code != http.StatusOK {
		t.Fatalf("user1 analyze got %d: %s", anRec.Code, anRec.Body.String())
	}
	var rep models.ScanReport
	if err := json.Unmarshal(anRec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal scan report: %v", err)
	}

	// user2 (authenticated, active session) attempts to read user1's report -> MUST be 403 Forbidden
	idorRec := env.doJSON(http.MethodGet, fmt.Sprintf("/api/history/%d", rep.ID), env.user2Tok, nil)
	if idorRec.Code != http.StatusForbidden {
		t.Fatalf("regression DAST-M01 (IDOR): user2 reading user1 scan %d got %d; want 403", rep.ID, idorRec.Code)
	}

	// Owner user1 still gets 200 OK
	ownRec := env.doJSON(http.MethodGet, fmt.Sprintf("/api/history/%d", rep.ID), env.user1Tok, nil)
	if ownRec.Code != http.StatusOK {
		t.Fatalf("owner user1 reading own scan %d got %d; want 200", rep.ID, ownRec.Code)
	}

	// Admin still gets 200 OK
	admRec := env.doJSON(http.MethodGet, fmt.Sprintf("/api/history/%d", rep.ID), env.adminTok, nil)
	if admRec.Code != http.StatusOK {
		t.Fatalf("admin reading user1 scan %d got %d; want 200", rep.ID, admRec.Code)
	}

	// Verify audit trail captured SECURITY_ALERT: IDOR_ATTEMPT_BLOCKED
	auditRec := env.doJSON(http.MethodGet, "/api/admin/audit", env.adminTok, nil)
	if !strings.Contains(auditRec.Body.String(), "IDOR_ATTEMPT_BLOCKED") {
		t.Fatalf("expected IDOR_ATTEMPT_BLOCKED in admin audit log, got: %s", auditRec.Body.String())
	}
}

// TestSecurityRegression_CookieFlagsHeadersAndStaticDir verifies Lab 11 gosec G124 & ZAP 10010/10020/10021/10038/10054 fixes.
func TestSecurityRegression_CookieFlagsHeadersAndStaticDir(t *testing.T) {
	env := setupIntegrationEnv(t)
	env.srv.StaticDir = filepath.Join("..", "..", "web")
	env.srv.OpenAPIPath = filepath.Join("..", "..", "api", "openapi.yaml")
	h := env.srv.Handler()

	// 1. Check login Set-Cookie has HttpOnly and SameSite=Lax
	body, _ := json.Marshal(map[string]string{"username": "user1", "password": "UserPass123!"})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie on login")
	}
	c := cookies[0]
	if !c.HttpOnly {
		t.Fatal("regression G124/ZAP-10010: session cookie missing HttpOnly flag")
	}
	if !c.Secure {
		t.Fatal("regression G124: session cookie missing Secure flag")
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("regression G124/ZAP-10054: session cookie SameSite=%v; want Lax", c.SameSite)
	}

	// 2. Check security headers on HTML index page
	idxReq := httptest.NewRequest(http.MethodGet, "/", nil)
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET / got %d", idxRec.Code)
	}
	for hdr, substr := range map[string]string{
		"Content-Security-Policy": "frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
	} {
		got := idxRec.Header().Get(hdr)
		if !strings.Contains(got, substr) {
			t.Fatalf("regression ZAP headers: header %s=%q missing %q", hdr, got, substr)
		}
	}

	// 3. Check API responses include Cache-Control: no-store
	apiReq := httptest.NewRequest(http.MethodGet, "/api/history", nil)
	apiReq.Header.Set("Authorization", "Bearer "+env.user1Tok)
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, apiReq)
	if !strings.Contains(apiRec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control: no-store on /api/history, got %q", apiRec.Header().Get("Cache-Control"))
	}

	// 4. Check directory listing on /static/ is disabled (404), while /static/app.js remains 200
	dirReq := httptest.NewRequest(http.MethodGet, "/static/", nil)
	dirRec := httptest.NewRecorder()
	h.ServeHTTP(dirRec, dirReq)
	if dirRec.Code != http.StatusNotFound {
		t.Fatalf("regression DAST-M04: GET /static/ returned %d; want 404 (no directory listing)", dirRec.Code)
	}

	jsReq := httptest.NewRequest(http.MethodGet, "/static/app.js", nil)
	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, jsReq)
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /static/app.js returned %d; want 200", jsRec.Code)
	}
}

// TestSecurityRegression_CSRFProtection verifies Lab 11 iteration-2 fix for ZAP 10202 (CWE-352).
func TestSecurityRegression_CSRFProtection(t *testing.T) {
	env := setupIntegrationEnv(t)
	env.srv.StaticDir = filepath.Join("..", "..", "web")
	h := env.srv.Handler()

	// 1. Cross-site Sec-Fetch-Site blocked with 403
	req1 := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewReader([]byte(`{"url":"https://example.org"}`)))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Authorization", "Bearer "+env.user1Tok)
	req1.Header.Set("Sec-Fetch-Site", "cross-site")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("regression ZAP-10202: cross-site POST got %d; want 403", rec1.Code)
	}

	// 2. Mismatched Origin header blocked with 403
	req2 := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewReader([]byte(`{"url":"https://example.org"}`)))
	req2.Host = "127.0.0.1:18180"
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer "+env.user1Tok)
	req2.Header.Set("Origin", "https://evil.example")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("regression ZAP-10202: cross-origin POST got %d; want 403", rec2.Code)
	}

	// 3. Plain HTML form Content-Type rejected with 415 Unsupported Media Type
	req3 := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewReader([]byte("url=https://example.org")))
	req3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req3.Header.Set("Authorization", "Bearer "+env.user1Tok)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("regression ZAP-10202: form-urlencoded POST got %d; want 415", rec3.Code)
	}

	// 4. Index page injects fresh non-placeholder csrf_token
	idxReq := httptest.NewRequest(http.MethodGet, "/", nil)
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, idxReq)
	body := idxRec.Body.String()
	if strings.Contains(body, "__CSRF_TOKEN__") || !strings.Contains(body, `name="csrf_token"`) {
		t.Fatal("regression ZAP-10202: index page must inject CSPRNG csrf_token into forms")
	}
}
