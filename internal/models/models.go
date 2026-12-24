package models

import "time"

// User represents an authenticated user or administrator in RedirectAnalyzer.
type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"` // "user" or "admin"
	CreatedAt    time.Time `json:"created_at"`
}

// Session represents an authenticated user session.
type Session struct {
	Token     string    `json:"-"`
	UserID    int64     `json:"user_id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AnalyzeRequest defines input parameters for POST /api/analyze.
type AnalyzeRequest struct {
	URL        string `json:"url"`
	MaxHops    int    `json:"max_hops,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
}

// TLSInfo holds TLS certificate metadata for an HTTPS hop (FR-08).
type TLSInfo struct {
	Version     string   `json:"version"`
	Valid       bool     `json:"valid"`
	Issuer      string   `json:"issuer,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	NotBefore   string   `json:"not_before,omitempty"`
	NotAfter    string   `json:"not_after,omitempty"`
	VerifyError string   `json:"verify_error,omitempty"`
	DNSNames    []string `json:"dns_names,omitempty"`
}

// HopInfo describes one step in an HTTP redirect chain (FR-02, FR-03, FR-08).
type HopInfo struct {
	HopIndex       int                 `json:"hop_index"`
	URL            string              `json:"url"`
	ResolvedIP     string              `json:"resolved_ip,omitempty"`
	StatusCode     int                 `json:"status_code"`
	StatusText     string              `json:"status_text"`
	RedirectType   string              `json:"redirect_type,omitempty"` // "http_3xx", "meta_refresh", ""
	Location       string              `json:"location,omitempty"`
	Explanation    string              `json:"explanation,omitempty"`
	Headers        map[string][]string `json:"headers"`
	TLS            *TLSInfo            `json:"tls,omitempty"`
	ResponseTimeMs int64               `json:"response_time_ms"`
	BodyBytesRead  int64               `json:"body_bytes_read"`
	BodyTruncated  bool                `json:"body_truncated,omitempty"`
	Warnings       []string            `json:"warnings,omitempty"`
}

// ScanReport is the full structured result of a redirect chain analysis.
type ScanReport struct {
	ID              int64     `json:"id"`
	UserID          int64     `json:"user_id"`
	TargetURL       string    `json:"target_url"`
	FinalURL        string    `json:"final_url"`
	Status          string    `json:"status"` // OK, LOOP_DETECTED, LIMIT_EXCEEDED, SSRF_BLOCKED, BLACKLISTED, TIMEOUT, ERROR
	StatusMessage   string    `json:"status_message,omitempty"`
	HopCount        int       `json:"hop_count"`
	TotalDurationMs int64     `json:"total_duration_ms"`
	Hops            []HopInfo `json:"hops"`
	Warnings        []string  `json:"warnings,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// ScanSummary is a compact projection returned by GET /api/history.
type ScanSummary struct {
	ID              int64     `json:"id"`
	UserID          int64     `json:"user_id"`
	Username        string    `json:"username,omitempty"`
	TargetURL       string    `json:"target_url"`
	FinalURL        string    `json:"final_url"`
	Status          string    `json:"status"`
	HopCount        int       `json:"hop_count"`
	TotalDurationMs int64     `json:"total_duration_ms"`
	CreatedAt       time.Time `json:"created_at"`
}

// BlacklistRule represents a dynamic domain or IP/CIDR block entry (FR-11).
type BlacklistRule struct {
	ID        int64     `json:"id"`
	Entry     string    `json:"entry"`
	EntryType string    `json:"entry_type"` // "cidr" or "domain"
	Reason    string    `json:"reason"`
	CreatedBy int64     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// AuditLog records security and analysis events (FR-12, R-1).
type AuditLog struct {
	ID           int64     `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	UserID       int64     `json:"user_id"`
	ClientIPHash string    `json:"client_ip_hash"`
	Action       string    `json:"action"`
	TargetURL    string    `json:"target_url"`
	ResultStatus string    `json:"result_status"`
	Details      string    `json:"details,omitempty"`
}

// APIError is the standardized RESTful JSON error envelope (NFR-07).
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
