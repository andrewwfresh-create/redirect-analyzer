package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"redirect-analyzer/internal/models"
)

var (
	ErrNotFound  = errors.New("запис не знайдено")
	ErrDuplicate = errors.New("запис вже існує")
)

// Store wraps the relational SQLite database (D1, D2, D3 in Lab 09 DFD).
type Store struct {
	db     *sql.DB
	ipSalt string
}

// Open initializes the SQLite database with WAL mode, foreign keys, and schema migrations.
func Open(dsn string, ipSalt string) (*Store, error) {
	if ipSalt == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("не вдалося згенерувати сіль журналу аудиту: %w", err)
		}
		ipSalt = hex.EncodeToString(buf)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("не вдалося відкрити SQLite БД: %w", err)
	}
	// Single writer pool prevents SQLITE_BUSY under high concurrent load (NFR-06).
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, ipSalt: ipSalt}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	pragmas := []string{
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA busy_timeout = 5000;`,
	}
	for _, p := range pragmas {
		if _, err := s.db.Exec(p); err != nil {
			return fmt.Errorf("помилка налаштування PRAGMA (%s): %w", p, err)
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL CHECK(role IN ('user', 'admin')),
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	token TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	expires_at DATETIME NOT NULL,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	target_url TEXT NOT NULL,
	final_url TEXT NOT NULL,
	status TEXT NOT NULL,
	hop_count INTEGER NOT NULL,
	total_duration_ms INTEGER NOT NULL,
	report_json TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS blacklist (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	entry TEXT NOT NULL UNIQUE,
	entry_type TEXT NOT NULL CHECK(entry_type IN ('cidr', 'domain')),
	reason TEXT NOT NULL DEFAULT '',
	created_by INTEGER NOT NULL,
	created_at DATETIME NOT NULL,
	FOREIGN KEY(created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp DATETIME NOT NULL,
	user_id INTEGER NOT NULL,
	client_ip_hash TEXT NOT NULL,
	action TEXT NOT NULL,
	target_url TEXT NOT NULL,
	result_status TEXT NOT NULL,
	details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("помилка міграції схеми БД: %w", err)
	}
	return nil
}

// HashClientIP computes salted SHA-256 hash of client IP per Data Catalog Table 6.1 (GDPR minimization).
func (s *Store) HashClientIP(clientIP string) string {
	sum := sha256.Sum256([]byte(s.ipSalt + ":" + strings.TrimSpace(clientIP)))
	return hex.EncodeToString(sum[:])
}

// CreateUser inserts a new user record.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash, role string) (*models.User, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users(username, password_hash, role, created_at) VALUES(?, ?, ?, ?)`,
		username, passwordHash, role, now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &models.User{
		ID:           id,
		Username:     username,
		PasswordHash: passwordHash,
		Role:         role,
		CreatedAt:    now,
	}, nil
}

// GetUserByUsername fetches a user by login name.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*models.User, error) {
	u := &models.User{}
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?`,
		username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// CreateSession stores a session token.
func (s *Store) CreateSession(ctx context.Context, token string, userID int64, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions(token, user_id, expires_at) VALUES(?, ?, ?)`,
		token, userID, expiresAt.UTC(),
	)
	return err
}

// GetSession looks up a valid, non-expired session.
func (s *Store) GetSession(ctx context.Context, token string) (*models.Session, error) {
	sess := &models.Session{Token: token}
	err := s.db.QueryRowContext(ctx,
		`SELECT s.user_id, u.username, u.role, s.expires_at
		 FROM sessions s
		 JOIN users u ON u.id = s.user_id
		 WHERE s.token = ?`,
		token,
	).Scan(&sess.UserID, &sess.Username, &sess.Role, &sess.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		_ = s.DeleteSession(ctx, token)
		return nil, ErrNotFound
	}
	return sess, nil
}

// DeleteSession revokes a session token.
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token = ?`, token)
	return err
}

// SaveScan persists a ScanReport into D1 (scans table).
func (s *Store) SaveScan(ctx context.Context, report *models.ScanReport) (int64, error) {
	rawJSON, err := json.Marshal(report)
	if err != nil {
		return 0, err
	}
	createdAt := report.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO scans(user_id, target_url, final_url, status, hop_count, total_duration_ms, report_json, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		report.UserID, report.TargetURL, report.FinalURL, report.Status,
		report.HopCount, report.TotalDurationMs, string(rawJSON), createdAt,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	report.ID = id
	return id, nil
}

// ListScansByUser returns scan history belonging to a specific user (FR-10).
func (s *Store) ListScansByUser(ctx context.Context, userID int64, limit int) ([]models.ScanSummary, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, target_url, final_url, status, hop_count, total_duration_ms, created_at
		 FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT ?`,
		userID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]models.ScanSummary, 0)
	for rows.Next() {
		var item models.ScanSummary
		if err := rows.Scan(&item.ID, &item.UserID, &item.TargetURL, &item.FinalURL,
			&item.Status, &item.HopCount, &item.TotalDurationMs, &item.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// ListAllScans returns scan history across all users for administrators (FR-12).
func (s *Store) ListAllScans(ctx context.Context, limit int) ([]models.ScanSummary, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT sc.id, sc.user_id, u.username, sc.target_url, sc.final_url, sc.status, sc.hop_count, sc.total_duration_ms, sc.created_at
		 FROM scans sc
		 JOIN users u ON u.id = sc.user_id
		 ORDER BY sc.id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]models.ScanSummary, 0)
	for rows.Next() {
		var item models.ScanSummary
		if err := rows.Scan(&item.ID, &item.UserID, &item.Username, &item.TargetURL, &item.FinalURL,
			&item.Status, &item.HopCount, &item.TotalDurationMs, &item.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// GetScanByID retrieves a full scan report by ID.
func (s *Store) GetScanByID(ctx context.Context, scanID int64) (*models.ScanReport, error) {
	var userID int64
	var rawJSON string
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, report_json FROM scans WHERE id = ?`, scanID,
	).Scan(&userID, &rawJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var report models.ScanReport
	if err := json.Unmarshal([]byte(rawJSON), &report); err != nil {
		return nil, err
	}
	report.ID = scanID
	report.UserID = userID
	return &report, nil
}

// AddBlacklist inserts a dynamic domain or CIDR block rule (FR-11, D2).
func (s *Store) AddBlacklist(ctx context.Context, entry, entryType, reason string, createdBy int64) (*models.BlacklistRule, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO blacklist(entry, entry_type, reason, created_by, created_at) VALUES(?, ?, ?, ?, ?)`,
		entry, entryType, reason, createdBy, now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &models.BlacklistRule{
		ID:        id,
		Entry:     entry,
		EntryType: entryType,
		Reason:    reason,
		CreatedBy: createdBy,
		CreatedAt: now,
	}, nil
}

// ListBlacklist returns all active blacklist rules (FR-11, D2).
func (s *Store) ListBlacklist(ctx context.Context) ([]models.BlacklistRule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, entry, entry_type, reason, created_by, created_at FROM blacklist ORDER BY id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	rules := make([]models.BlacklistRule, 0)
	for rows.Next() {
		var r models.BlacklistRule
		if err := rows.Scan(&r.ID, &r.Entry, &r.EntryType, &r.Reason, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// DeleteBlacklist removes a blacklist rule by ID (FR-11).
func (s *Store) DeleteBlacklist(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM blacklist WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// WriteAudit appends an immutable audit event into D3 (FR-12, R-1).
func (s *Store) WriteAudit(ctx context.Context, userID int64, clientIP, action, targetURL, resultStatus, details string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_logs(timestamp, user_id, client_ip_hash, action, target_url, result_status, details)
		 VALUES(?, ?, ?, ?, ?, ?, ?)`,
		time.Now().UTC(), userID, s.HashClientIP(clientIP), action, targetURL, resultStatus, details,
	)
	return err
}

// ListAuditLogs returns recent audit events for administrators (FR-12).
func (s *Store) ListAuditLogs(ctx context.Context, limit int) ([]models.AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, timestamp, user_id, client_ip_hash, action, target_url, result_status, details
		 FROM audit_logs ORDER BY id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var l models.AuditLog
		if err := rows.Scan(&l.ID, &l.Timestamp, &l.UserID, &l.ClientIPHash,
			&l.Action, &l.TargetURL, &l.ResultStatus, &l.Details); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}
