package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"redirect-analyzer/internal/api"
	"redirect-analyzer/internal/auth"
	"redirect-analyzer/internal/crawler"
	"redirect-analyzer/internal/ssrf"
	"redirect-analyzer/internal/storage"
)

func main() {
	addr := flag.String("addr", envOrDefault("RA_ADDR", "127.0.0.1:8080"), "HTTP listen address")
	dbPath := flag.String("db", envOrDefault("RA_DB_PATH", "data/redirect_analyzer.db"), "SQLite database path")
	staticDir := flag.String("static", envOrDefault("RA_STATIC_DIR", "web"), "Static web directory")
	openAPIPath := flag.String("openapi", envOrDefault("RA_OPENAPI_PATH", "api/openapi.yaml"), "OpenAPI 3.0 spec path")
	allowTargets := flag.String("test-allow-target", envOrDefault("RA_TEST_ALLOW_TARGET", ""), "Comma-separated pinned local mock host:port allowed on test stand")
	rateLimit := flag.Int("rate-limit", envOrInt("RA_RATE_LIMIT", 60), "Max /api/analyze requests per minute per user (0 disables)")
	seedDemo := flag.Bool("seed-demo", envOrBool("RA_SEED_DEMO", true), "Seed synthetic local stand accounts (user1, user2, admin1)")
	flag.Parse()

	if dir := filepath.Dir(*dbPath); dir != "" && dir != "." {
		// Remediates Lab 11 SAST gosec G301 (CWE-276): restrict database directory mode to 0750.
		if err := os.MkdirAll(dir, 0o750); err != nil {
			log.Fatalf("не вдалося створити каталог БД %s: %v", dir, err)
		}
	}

	auditSalt := os.Getenv("RA_AUDIT_SALT")
	if auditSalt == "" {
		// Remediates Lab 11 secret-hygiene finding: generate ephemeral CSPRNG salt instead of literal.
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("не вдалося згенерувати сіль журналу аудиту: %v", err)
		}
		auditSalt = hex.EncodeToString(buf)
	}
	store, err := storage.Open(*dbPath, auditSalt)
	if err != nil {
		log.Fatalf("помилка ініціалізації сховища: %v", err)
	}
	defer store.Close()

	authSvc := auth.NewService(store)
	if *seedDemo {
		seedDemoAccounts(context.Background(), authSvc)
	}

	guard := ssrf.NewGuard(store, 3*time.Second)
	if strings.TrimSpace(*allowTargets) != "" {
		guard.AllowedTestTargets = make(map[string]bool)
		for _, item := range strings.Split(*allowTargets, ",") {
			t := strings.TrimSpace(strings.ToLower(item))
			if t != "" {
				guard.AllowedTestTargets[t] = true
			}
		}
	}

	engine := crawler.NewEngine(guard)
	srv := api.NewServer(store, authSvc, engine, *staticDir, *openAPIPath)
	srv.RateLimit = *rateLimit

	// Remediates Lab 11 SAST gosec G114 (CWE-676): enforce explicit HTTP server timeouts.
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("RedirectAnalyzer слухає на http://%s (DB=%s, RateLimit=%d/min)", *addr, *dbPath, *rateLimit)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("помилка HTTP сервера: %v", err)
	}
}

func seedDemoAccounts(ctx context.Context, authSvc *auth.Service) {
	accounts := []struct {
		user string
		pass string
		role string
	}{
		{envOrDefault("RA_DEMO_USER1", "user1"), envOrDefault("RA_DEMO_USER1_PASS", "UserPass123!"), "user"},
		{envOrDefault("RA_DEMO_USER2", "user2"), envOrDefault("RA_DEMO_USER2_PASS", "User2Pass123!"), "user"},
		{envOrDefault("RA_DEMO_ADMIN", "admin1"), envOrDefault("RA_DEMO_ADMIN_PASS", "AdminPass123!"), "admin"},
	}
	for _, a := range accounts {
		_, err := authSvc.Register(ctx, a.user, a.pass, a.role)
		if err != nil && err != storage.ErrDuplicate {
			log.Printf("попередження створення демо-користувача %s: %v", a.user, err)
		}
	}
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envOrInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envOrBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}
