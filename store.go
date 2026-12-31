package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"
)

var (
	ErrNotFound           = errors.New("session not found")
	ErrTokenReuseDetected = errors.New("refresh token reuse detected")
	ErrInvalidSession     = errors.New("invalid session")
)

type Session struct {
	ID, FamilyID, UserID, Tenant                     string
	Roles                                            []string
	Grants                                           map[string][]string
	AuthMethods                                      []string
	AuthTime                                         time.Time
	TokenHash, ParentHash, AccessToken, RefreshToken string
	CreatedAt, ExpiresAt, AbsoluteExpiresAt          time.Time
	UpstreamExpiresAt                                time.Time
	RotatedAt, RevokedAt                             *time.Time
	RevokeReason                                     string
}

type Store interface {
	Create(context.Context, Session) error
	Get(context.Context, string) (Session, error)
	Rotate(context.Context, string, string, Session, time.Duration) (Session, error)
	RevokeSession(context.Context, string, string) error
	RevokeUser(context.Context, string, string) error
}

func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func cloneSession(s Session) Session {
	s.Roles = slices.Clone(s.Roles)
	s.AuthMethods = slices.Clone(s.AuthMethods)
	s.Grants = maps.Clone(s.Grants)
	for k, v := range s.Grants {
		s.Grants[k] = slices.Clone(v)
	}
	if s.RotatedAt != nil {
		t := *s.RotatedAt
		s.RotatedAt = &t
	}
	if s.RevokedAt != nil {
		t := *s.RevokedAt
		s.RevokedAt = &t
	}
	return s
}

func validSession(s Session) bool {
	return s.ID != "" && s.FamilyID != "" && s.UserID != "" && s.TokenHash != "" && !s.ExpiresAt.IsZero() && !s.AbsoluteExpiresAt.IsZero()
}

type MemoryStore struct {
	mu       sync.Mutex
	sessions map[string]Session
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{sessions: make(map[string]Session)} }
func (m *MemoryStore) Create(ctx context.Context, s Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validSession(s) || s.RevokedAt != nil || s.RotatedAt != nil {
		return ErrInvalidSession
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range m.sessions {
		if v.FamilyID == s.FamilyID && v.RevokedAt != nil {
			return ErrSessionRevoked
		}
		if v.ID == s.ID || v.TokenHash == s.TokenHash || v.FamilyID == s.FamilyID {
			return ErrInvalidSession
		}
	}
	m.sessions[s.TokenHash] = cloneSession(s)
	return nil
}
func (m *MemoryStore) Get(ctx context.Context, hash string) (Session, error) {
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[hash]
	if !ok {
		return Session{}, ErrNotFound
	}
	return cloneSession(s), nil
}
func (m *MemoryStore) Rotate(ctx context.Context, familyID, oldHash string, next Session, grace time.Duration) (Session, error) {
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.sessions[oldHash]
	if !ok || old.FamilyID != familyID {
		return Session{}, ErrNotFound
	}
	now := time.Now().UTC()
	if old.RevokedAt != nil || (old.RotatedAt != nil && (grace <= 0 || now.Sub(*old.RotatedAt) > grace)) {
		for k, s := range m.sessions {
			if s.FamilyID == familyID {
				s.RevokedAt = &now
				s.RevokeReason = "refresh_token_reuse"
				m.sessions[k] = s
			}
		}
		return Session{}, ErrTokenReuseDetected
	}
	if !now.Before(old.ExpiresAt) || !now.Before(old.AbsoluteExpiresAt) {
		return Session{}, ErrInvalidSession
	}
	if old.RotatedAt != nil {
		for _, s := range m.sessions {
			if s.FamilyID == familyID && s.ParentHash == oldHash && s.RevokedAt == nil {
				if !now.Before(s.ExpiresAt) || !now.Before(s.AbsoluteExpiresAt) || s.RotatedAt != nil {
					return Session{}, ErrInvalidSession
				}
				return cloneSession(s), nil
			}
		}
		return Session{}, ErrInvalidSession
	}
	if !validSession(next) || !now.Before(next.ExpiresAt) || !now.Before(next.AbsoluteExpiresAt) || next.FamilyID != familyID || next.UserID != old.UserID || next.AbsoluteExpiresAt.After(old.AbsoluteExpiresAt) || next.RevokedAt != nil || next.RotatedAt != nil {
		return Session{}, ErrInvalidSession
	}
	for _, s := range m.sessions {
		if s.ID == next.ID || s.TokenHash == next.TokenHash {
			return Session{}, ErrInvalidSession
		}
	}
	old.RotatedAt = &now
	m.sessions[oldHash] = old
	next.ParentHash = oldHash
	m.sessions[next.TokenHash] = cloneSession(next)
	return cloneSession(next), nil
}
func (m *MemoryStore) RevokeSession(ctx context.Context, id, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	family := ""
	for _, s := range m.sessions {
		if s.ID == id {
			family = s.FamilyID
			break
		}
	}
	if family == "" {
		return ErrNotFound
	}
	now := time.Now().UTC()
	for k, s := range m.sessions {
		if s.FamilyID == family && s.RevokedAt == nil {
			s.RevokedAt = &now
			s.RevokeReason = reason
			m.sessions[k] = s
		}
	}
	return nil
}
func (m *MemoryStore) RevokeUser(ctx context.Context, userID, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for k, s := range m.sessions {
		if s.UserID == userID && s.RevokedAt == nil {
			s.RevokedAt = &now
			s.RevokeReason = reason
			m.sessions[k] = s
		}
	}
	return nil
}
