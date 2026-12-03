package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/bcrypt"

	"redirect-analyzer/internal/models"
	"redirect-analyzer/internal/storage"
)

const (
	SessionCookieName = "ra_session"
	SessionTTL        = 24 * time.Hour
)

var (
	ErrInvalidCredentials = errors.New("невірне ім'я користувача або пароль")
	ErrUnauthorized       = errors.New("потрібна автентифікація")
	ErrForbidden          = errors.New("недостатньо прав доступу")
)

// Service manages password verification and cryptographic session tokens.
type Service struct {
	store *storage.Store
}

// NewService constructs an authentication Service.
func NewService(store *storage.Store) *Service {
	return &Service{store: store}
}

// Register creates a user with bcrypt-hashed password.
func (s *Service) Register(ctx context.Context, username, password, role string) (*models.User, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("помилка хешування пароля: %w", err)
	}
	return s.store.CreateUser(ctx, username, string(hash), role)
}

// Login validates credentials and returns a newly minted cryptographic session.
func (s *Service) Login(ctx context.Context, username, password string) (*models.Session, error) {
	user, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return nil, ErrInvalidCredentials
	}

	token, err := generateToken(32)
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(SessionTTL)
	if err := s.store.CreateSession(ctx, token, user.ID, expiresAt); err != nil {
		return nil, err
	}

	return &models.Session{
		Token:     token,
		UserID:    user.ID,
		Username:  user.Username,
		Role:      user.Role,
		ExpiresAt: expiresAt,
	}, nil
}

// Authenticate resolves a session token into an active Session.
func (s *Service) Authenticate(ctx context.Context, token string) (*models.Session, error) {
	if token == "" {
		return nil, ErrUnauthorized
	}
	sess, err := s.store.GetSession(ctx, token)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrUnauthorized
		}
		return nil, err
	}
	return sess, nil
}

// Logout invalidates the given session token.
func (s *Service) Logout(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	return s.store.DeleteSession(ctx, token)
}

func generateToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("помилка криптографічної генерації токена: %w", err)
	}
	return hex.EncodeToString(b), nil
}
