package storage

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"redirect-analyzer/internal/models"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(dbPath, "test-salt-123")
	if err != nil {
		t.Fatalf("Open(%s): %v", dbPath, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestStore_UsersSessionsAndExpiry(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, "alice", "hash1", "user")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := st.CreateUser(ctx, "alice", "hash2", "user"); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}

	if err := st.CreateSession(ctx, "tok-valid", u.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sess, err := st.GetSession(ctx, "tok-valid")
	if err != nil || sess.Username != "alice" || sess.Role != "user" {
		t.Fatalf("GetSession failed: sess=%+v err=%v", sess, err)
	}

	// Expired session must be rejected and purged
	if err := st.CreateSession(ctx, "tok-expired", u.ID, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("CreateSession expired: %v", err)
	}
	if _, err := st.GetSession(ctx, "tok-expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for expired token, got %v", err)
	}
}

func TestStore_ScansBlacklistAuditAndConcurrency(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	u1, _ := st.CreateUser(ctx, "u1", "h1", "user")
	admin, _ := st.CreateUser(ctx, "adm", "h2", "admin")

	// Blacklist CRUD + duplicate preservation
	rule, err := st.AddBlacklist(ctx, "203.0.113.0/24", "cidr", "test", admin.ID)
	if err != nil {
		t.Fatalf("AddBlacklist: %v", err)
	}
	if _, err := st.AddBlacklist(ctx, "203.0.113.0/24", "cidr", "dup", admin.ID); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	rules, _ := st.ListBlacklist(ctx)
	if len(rules) != 1 || rules[0].ID != rule.ID {
		t.Fatalf("expected 1 preserved rule after duplicate error, got %+v", rules)
	}
	if err := st.DeleteBlacklist(ctx, rule.ID); err != nil {
		t.Fatalf("DeleteBlacklist: %v", err)
	}
	if err := st.DeleteBlacklist(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for nonexistent rule, got %v", err)
	}

	// Audit log hashes IP (GDPR minimization)
	rawIP := "192.0.2.44"
	if err := st.WriteAudit(ctx, u1.ID, rawIP, "ANALYZE", "https://example.org", "OK", "hops=2"); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	logs, err := st.ListAuditLogs(ctx, 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("ListAuditLogs: len=%d err=%v", len(logs), err)
	}
	if logs[0].ClientIPHash == rawIP || len(logs[0].ClientIPHash) != 64 {
		t.Fatalf("expected 64-hex SHA-256 hash of client IP, got %q", logs[0].ClientIPHash)
	}

	// Concurrent 50-goroutine writes to SQLite (NFR-06)
	var wg sync.WaitGroup
	errCh := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep := &models.ScanReport{
				UserID:          u1.ID,
				TargetURL:       fmt.Sprintf("https://example.org/item/%d", idx),
				FinalURL:        "https://example.org/final",
				Status:          "OK",
				HopCount:        2,
				TotalDurationMs: 12,
				CreatedAt:       time.Now().UTC(),
			}
			if _, err := st.SaveScan(ctx, rep); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent SaveScan failed: %v", err)
	}

	list, err := st.ListScansByUser(ctx, u1.ID, 100)
	if err != nil || len(list) != 50 {
		t.Fatalf("expected 50 persisted scans, got len=%d err=%v", len(list), err)
	}
}
