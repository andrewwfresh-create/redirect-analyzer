package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"redirect-analyzer/internal/auth"
	"redirect-analyzer/internal/crawler"
	"redirect-analyzer/internal/models"
	"redirect-analyzer/internal/ssrf"
	"redirect-analyzer/internal/storage"
	"redirect-analyzer/internal/validator"
)

const (
	// AuthBearerTokenPrefix is a protocol prefix, not a secret (candidate for SAST G101 analysis).
	AuthBearerTokenPrefix = "Bearer "
	maxRequestBodyBytes   = 64 * 1024
)

type ctxKey string

const sessionCtxKey ctxKey = "session"

// Server exposes the RedirectAnalyzer REST API and Web Frontend (FR-01..FR-12, NFR-07).
type Server struct {
	Store       *storage.Store
	Auth        *auth.Service
	Engine      *crawler.Engine
	StaticDir   string
	OpenAPIPath string
	RateLimit   int // max /api/analyze requests per minute per user (0 = disabled for load tests)

	rlMu      sync.Mutex
	rlBuckets map[int64][]time.Time
}

// NewServer constructs a configured HTTP Server.
func NewServer(store *storage.Store, authSvc *auth.Service, engine *crawler.Engine, staticDir, openAPIPath string) *Server {
	return &Server{
		Store:       store,
		Auth:        authSvc,
		Engine:      engine,
		StaticDir:   staticDir,
		OpenAPIPath: openAPIPath,
		RateLimit:   60,
		rlBuckets:   make(map[int64][]time.Time),
	}
}

// Handler builds the HTTP routing table using Go 1.22+ enhanced net/http ServeMux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /api/openapi.yaml", s.handleOpenAPI)

	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.requireAuth(s.handleLogout))
	mux.HandleFunc("GET /api/auth/me", s.requireAuth(s.handleMe))

	mux.HandleFunc("POST /api/analyze", s.requireAuth(s.handleAnalyze))
	mux.HandleFunc("GET /api/history", s.requireAuth(s.handleHistoryList))
	mux.HandleFunc("GET /api/history/{id}", s.requireAuth(s.handleHistoryDetail))

	mux.HandleFunc("GET /api/admin/blacklist", s.requireAdmin(s.handleBlacklistList))
	mux.HandleFunc("POST /api/admin/blacklist", s.requireAdmin(s.handleBlacklistCreate))
	mux.HandleFunc("DELETE /api/admin/blacklist/{id}", s.requireAdmin(s.handleBlacklistDelete))
	mux.HandleFunc("GET /api/admin/audit", s.requireAdmin(s.handleAdminAudit))
	mux.HandleFunc("GET /api/admin/history", s.requireAdmin(s.handleAdminHistory))

	if s.StaticDir != "" {
		staticSubdir := filepath.Join(s.StaticDir, "static")
		// Remediates Lab 11 DAST-M04 (CWE-548) without CWE-22 path traversal: wrap http.Dir to reject directories.
		fs := http.FileServer(noDirListingFS{fs: http.Dir(staticSubdir)})
		mux.Handle("GET /static/", http.StripPrefix("/static/", fs))
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				writeJSON(w, http.StatusNotFound, models.APIError{Code: "NOT_FOUND", Message: "маршрут не знайдено"})
				return
			}
			s.serveIndexWithCSRF(w, r)
		})
	}

	return withSecurityHeaders(withCSRFGuard(mux))
}

func (s *Server) serveIndexWithCSRF(w http.ResponseWriter, _ *http.Request) {
	raw, err := os.ReadFile(filepath.Join(s.StaticDir, "index.html"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "INTERNAL_ERROR", Message: "не вдалося завантажити вебінтерфейс"})
		return
	}
	tokBuf := make([]byte, 16)
	_, _ = rand.Read(tokBuf)
	csrfTok := hex.EncodeToString(tokBuf)
	http.SetCookie(w, &http.Cookie{
		Name:     "ra_csrf",
		Value:    csrfTok,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	htmlOut := strings.ReplaceAll(string(raw), "__CSRF_TOKEN__", csrfTok)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, htmlOut)
}

// withCSRFGuard enforces Fetch Metadata (Sec-Fetch-Site), same-origin Origin checks,
// and strict application/json Content-Type on state-changing JSON API endpoints (CWE-352).
func withCSRFGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
				writeJSON(w, http.StatusForbidden, models.APIError{Code: "CSRF_BLOCKED", Message: "міжсайтові запити зміни стану заборонено"})
				return
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if u, err := url.Parse(origin); err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeJSON(w, http.StatusForbidden, models.APIError{Code: "CSRF_BLOCKED", Message: "невідповідність заголовка Origin (CSRF)"})
					return
				}
			}
			if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/auth/logout" {
				ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
				if !strings.HasPrefix(ct, "application/json") {
					writeJSON(w, http.StatusUnsupportedMediaType, models.APIError{Code: "UNSUPPORTED_MEDIA_TYPE", Message: "очікується Content-Type: application/json"})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

type noDirListingFS struct {
	fs http.FileSystem
}

func (n noDirListingFS) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, os.ErrNotExist
	}
	return f, nil
}

// withSecurityHeaders enforces defense-in-depth HTTP headers (remediates Lab 11 ZAP 10038/10020/10021 & DAST-M04).
func withSecurityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "RedirectAnalyzer",
	})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if s.OpenAPIPath == "" {
		writeJSON(w, http.StatusNotFound, models.APIError{Code: "NOT_FOUND", Message: "OpenAPI специфікація не налаштована"})
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	http.ServeFile(w, r, s.OpenAPIPath)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "BAD_REQUEST", Message: "некоректний JSON запит"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "BAD_REQUEST", Message: "логін і пароль є обов'язковими"})
		return
	}

	sess, err := s.Auth.Login(r.Context(), req.Username, req.Password)
	if err != nil {
		_ = s.Store.WriteAudit(r.Context(), 0, extractClientIP(r), "LOGIN", req.Username, "FAILED", "invalid credentials")
		writeJSON(w, http.StatusUnauthorized, models.APIError{Code: "UNAUTHORIZED", Message: auth.ErrInvalidCredentials.Error()})
		return
	}

	// Remediates Lab 11 SAST gosec G124 & ZAP 10010/10054 (CWE-614/1004/1275):
	// HttpOnly prevents JS cookie theft, SameSite=Lax mitigates CSRF, Secure enforces secure transport/origin.
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    sess.Token,
		Path:     "/",
		Expires:  sess.ExpiresAt,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	_ = s.Store.WriteAudit(r.Context(), sess.UserID, extractClientIP(r), "LOGIN", "", "OK", "role="+sess.Role)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":    sess.Token,
		"user_id":  sess.UserID,
		"username": sess.Username,
		"role":     sess.Role,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	token := extractToken(r)
	sess := sessionFromCtx(r.Context())
	_ = s.Auth.Logout(r.Context(), token)
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	_ = s.Store.WriteAudit(r.Context(), sess.UserID, extractClientIP(r), "LOGOUT", "", "OK", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := sessionFromCtx(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":  sess.UserID,
		"username": sess.Username,
		"role":     sess.Role,
	})
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	sess := sessionFromCtx(r.Context())
	clientIP := extractClientIP(r)

	if !s.allowRate(sess.UserID) {
		_ = s.Store.WriteAudit(r.Context(), sess.UserID, clientIP, "ANALYZE", "", "RATE_LIMITED", "quota exceeded")
		writeJSON(w, http.StatusTooManyRequests, models.APIError{Code: "RATE_LIMITED", Message: "перевищено ліміт 60 запитів на хвилину"})
		return
	}

	var req models.AnalyzeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "BAD_REQUEST", Message: "некоректний JSON запит"})
		return
	}

	if _, err := validator.ValidateURL(req.URL); err != nil {
		_ = s.Store.WriteAudit(r.Context(), sess.UserID, clientIP, "ANALYZE", req.URL, "INVALID_URL", err.Error())
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "INVALID_URL", Message: err.Error()})
		return
	}

	maxHops, timeoutSec, ua, err := validator.ValidateAnalyzeOptions(req.MaxHops, req.TimeoutSec, req.UserAgent)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, models.APIError{Code: "INVALID_OPTIONS", Message: err.Error()})
		return
	}

	report, traceErr := s.Engine.Trace(r.Context(), req.URL, crawler.Options{
		MaxHops:      maxHops,
		HopTimeout:   time.Duration(timeoutSec) * time.Second,
		ChainTimeout: crawler.MaxChainTimeout,
		UserAgent:    ua,
	})

	if report != nil {
		report.UserID = sess.UserID
	}

	if traceErr != nil {
		switch {
		case errors.Is(traceErr, ssrf.ErrSSRFBlocked):
			_ = s.Store.WriteAudit(r.Context(), sess.UserID, clientIP, "ANALYZE", req.URL, "SECURITY_ALERT: SSRF_ATTEMPT_BLOCKED", traceErr.Error())
			writeJSON(w, http.StatusForbidden, models.APIError{
				Code:    "SSRF_BLOCKED",
				Message: "SSRF Blocked: Private IP detected — доступ до локальних та службових IP-адрес заборонено",
			})
			return
		case errors.Is(traceErr, ssrf.ErrBlacklisted):
			_ = s.Store.WriteAudit(r.Context(), sess.UserID, clientIP, "ANALYZE", req.URL, "BLACKLISTED", traceErr.Error())
			writeJSON(w, http.StatusForbidden, models.APIError{
				Code:    "BLACKLISTED",
				Message: traceErr.Error(),
			})
			return
		case errors.Is(traceErr, context.DeadlineExceeded):
			if report != nil {
				_, _ = s.Store.SaveScan(r.Context(), report)
			}
			_ = s.Store.WriteAudit(r.Context(), sess.UserID, clientIP, "ANALYZE", req.URL, "TIMEOUT", traceErr.Error())
			writeJSON(w, http.StatusRequestTimeout, models.APIError{
				Code:    "TIMEOUT",
				Message: "перевищено таймаут очікування відповіді цільового сервера",
			})
			return
		default:
			if report != nil {
				_, _ = s.Store.SaveScan(r.Context(), report)
			}
			_ = s.Store.WriteAudit(r.Context(), sess.UserID, clientIP, "ANALYZE", req.URL, "ERROR", traceErr.Error())
			writeJSON(w, http.StatusBadGateway, models.APIError{
				Code:    "UPSTREAM_ERROR",
				Message: traceErr.Error(),
			})
			return
		}
	}

	if _, err := s.Store.SaveScan(r.Context(), report); err != nil {
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "не вдалося зберегти звіт сканування"})
		return
	}
	_ = s.Store.WriteAudit(r.Context(), sess.UserID, clientIP, "ANALYZE", report.TargetURL, report.Status, "hops="+strconv.Itoa(report.HopCount))
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleHistoryList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFromCtx(r.Context())
	items, err := s.Store.ListScansByUser(r.Context(), sess.UserID, 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "помилка читання історії"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleHistoryDetail(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	scanID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || scanID <= 0 {
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "INVALID_ID", Message: "некоректний ідентифікатор звіту"})
		return
	}
	report, err := s.Store.GetScanByID(r.Context(), scanID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, models.APIError{Code: "NOT_FOUND", Message: "звіт не знайдено"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "помилка отримання звіту"})
		return
	}
	// Remediates Lab 11 DAST-M01 (CWE-639 / OWASP API1 BOLA/IDOR):
	// enforce scan ownership so regular users can access only their own reports (admin has full access).
	sess := sessionFromCtx(r.Context())
	if report.UserID != sess.UserID && sess.Role != "admin" {
		_ = s.Store.WriteAudit(r.Context(), sess.UserID, extractClientIP(r), "HISTORY_ACCESS_DENIED", r.URL.Path, "SECURITY_ALERT: IDOR_ATTEMPT_BLOCKED", "owner_id="+strconv.FormatInt(report.UserID, 10))
		writeJSON(w, http.StatusForbidden, models.APIError{Code: "FORBIDDEN", Message: "доступ до чужого звіту сканування заборонено"})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleBlacklistList(w http.ResponseWriter, r *http.Request) {
	rules, err := s.Store.ListBlacklist(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "помилка отримання чорного списку"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rules})
}

func (s *Server) handleBlacklistCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFromCtx(r.Context())
	var req struct {
		Entry     string `json:"entry"`
		EntryType string `json:"entry_type"`
		Reason    string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "BAD_REQUEST", Message: "некоректний JSON запит"})
		return
	}
	entry, entryType, err := validator.ValidateBlacklistEntry(req.Entry, req.EntryType)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "INVALID_RULE", Message: err.Error()})
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if len(reason) > 255 {
		reason = reason[:255]
	}

	rule, err := s.Store.AddBlacklist(r.Context(), entry, entryType, reason, sess.UserID)
	if err != nil {
		if errors.Is(err, storage.ErrDuplicate) {
			writeJSON(w, http.StatusConflict, models.APIError{Code: "DUPLICATE", Message: "таке правило вже існує у чорному списку"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "не вдалося додати правило"})
		return
	}
	s.Engine.CloseIdleConnections()
	_ = s.Store.WriteAudit(r.Context(), sess.UserID, extractClientIP(r), "BLACKLIST_ADD", entry, "OK", "type="+entryType)
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleBlacklistDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFromCtx(r.Context())
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, models.APIError{Code: "INVALID_ID", Message: "некоректний ідентифікатор правила"})
		return
	}
	if err := s.Store.DeleteBlacklist(r.Context(), id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, models.APIError{Code: "NOT_FOUND", Message: "правило не знайдено"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "помилка видалення правила"})
		return
	}
	_ = s.Store.WriteAudit(r.Context(), sess.UserID, extractClientIP(r), "BLACKLIST_DELETE", strconv.FormatInt(id, 10), "OK", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	logs, err := s.Store.ListAuditLogs(r.Context(), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "помилка читання журналу аудиту"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": logs})
}

func (s *Server) handleAdminHistory(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListAllScans(r.Context(), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.APIError{Code: "STORAGE_ERROR", Message: "помилка читання повної історії"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		sess, err := s.Auth.Authenticate(r.Context(), token)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, models.APIError{Code: "UNAUTHORIZED", Message: auth.ErrUnauthorized.Error()})
			return
		}
		ctx := context.WithValue(r.Context(), sessionCtxKey, sess)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFromCtx(r.Context())
		if sess.Role != "admin" {
			_ = s.Store.WriteAudit(r.Context(), sess.UserID, extractClientIP(r), "ADMIN_ACCESS_DENIED", r.URL.Path, "FORBIDDEN", "role="+sess.Role)
			writeJSON(w, http.StatusForbidden, models.APIError{Code: "FORBIDDEN", Message: auth.ErrForbidden.Error()})
			return
		}
		next(w, r)
	})
}

func (s *Server) allowRate(userID int64) bool {
	if s.RateLimit <= 0 {
		return true
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)

	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	prev := s.rlBuckets[userID]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= s.RateLimit {
		s.rlBuckets[userID] = kept
		return false
	}
	s.rlBuckets[userID] = append(kept, now)
	return true
}

func sessionFromCtx(ctx context.Context) *models.Session {
	sess, _ := ctx.Value(sessionCtxKey).(*models.Session)
	return sess
}

func extractToken(r *http.Request) string {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authHdr, AuthBearerTokenPrefix) {
		return strings.TrimSpace(strings.TrimPrefix(authHdr, AuthBearerTokenPrefix))
	}
	if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

func extractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
