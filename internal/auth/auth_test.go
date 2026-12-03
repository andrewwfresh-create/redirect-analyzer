package auth

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"redirect-analyzer/internal/storage"
)

func TestAuthService_RegisterLoginAuthenticateLogout(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "auth.db"), "auth-salt")
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	svc := NewService(st)
	ctx := context.Background()

	u, err := svc.Register(ctx, "tester", "StrongPass123!", "user")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if u.PasswordHash == "StrongPass123!" || u.PasswordHash == "" {
		t.Fatal("password must be bcrypt-hashed, not plaintext")
	}

	if _, err := svc.Login(ctx, "tester", "WrongPass"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on wrong password, got %v", err)
	}
	if _, err := svc.Login(ctx, "nobody", "StrongPass123!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on unknown user, got %v", err)
	}

	sess, err := svc.Login(ctx, "tester", "StrongPass123!")
	if err != nil {
		t.Fatalf("Login valid: %v", err)
	}
	if len(sess.Token) != 64 {
		t.Fatalf("expected 64-hex cryptographic token (32 bytes), got len=%d", len(sess.Token))
	}

	got, err := svc.Authenticate(ctx, sess.Token)
	if err != nil || got.UserID != u.ID || got.Role != "user" {
		t.Fatalf("Authenticate failed: got=%+v err=%v", got, err)
	}

	if _, err := svc.Authenticate(ctx, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for empty token, got %v", err)
	}

	if err := svc.Logout(ctx, sess.Token); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := svc.Authenticate(ctx, sess.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after logout, got %v", err)
	}
}
