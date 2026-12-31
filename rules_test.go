package auth

import (
	"context"
	"testing"
	"time"
)

func RuleReplayOutsideGraceRevokesFamily(graceSeconds uint8) bool {
	ctx := context.Background()
	m := NewMemoryStore()
	first := session("first")
	next := first
	next.ID, next.TokenHash = "next", "next-hash"
	other := session("other")
	if m.Create(ctx, first) != nil || m.Create(ctx, other) != nil {
		return false
	}
	if _, err := m.Rotate(ctx, first.FamilyID, first.TokenHash, next, time.Minute); err != nil {
		return false
	}
	old := m.sessions[first.TokenHash]
	rotated := time.Now().Add(-time.Duration(int(graceSeconds)+1) * time.Second)
	old.RotatedAt = &rotated
	m.sessions[first.TokenHash] = old
	if _, err := m.Rotate(ctx, first.FamilyID, first.TokenHash, Session{}, time.Duration(graceSeconds)*time.Second); err != ErrTokenReuseDetected {
		return false
	}
	for _, hash := range []string{first.TokenHash, next.TokenHash} {
		got, err := m.Get(ctx, hash)
		if err != nil || got.RevokedAt == nil || got.RevokeReason != "refresh_token_reuse" {
			return false
		}
	}
	got, err := m.Get(ctx, other.TokenHash)
	return err == nil && got.RevokedAt == nil
}

func RuleExpiredOrRevokedSessionsNotAccepted(kind uint8) bool {
	ctx := context.Background()
	m := NewMemoryStore()
	first := session("first")
	next := first
	next.ID, next.TokenHash = "next", "next-hash"
	now := time.Now()
	expired := now.Add(-time.Hour)
	if m.Create(ctx, first) != nil {
		return false
	}
	switch kind % 6 {
	case 0:
		first.ExpiresAt = expired
	case 1:
		first.AbsoluteExpiresAt = expired
	case 2:
		first.RevokedAt = &now
	case 3:
		next.ExpiresAt = expired
	case 4:
		first.RotatedAt = &now
		first.ExpiresAt = expired
		next.ParentHash = first.TokenHash
		m.sessions[next.TokenHash] = next
	case 5:
		first.RotatedAt = &now
		next.ExpiresAt = expired
		next.ParentHash = first.TokenHash
		m.sessions[next.TokenHash] = next
	}
	m.sessions[first.TokenHash] = first
	_, err := m.Rotate(ctx, first.FamilyID, first.TokenHash, next, time.Minute)
	return err != nil
}

func TestRules(t *testing.T) {
	for _, grace := range []uint8{0, 1, 255} {
		if !RuleReplayOutsideGraceRevokesFamily(grace) {
			t.Fatalf("family not revoked after grace %d", grace)
		}
	}
	for kind := uint8(0); kind < 6; kind++ {
		if !RuleExpiredOrRevokedSessionsNotAccepted(kind) {
			t.Errorf("expired or revoked session accepted: case %d", kind)
		}
	}
}
