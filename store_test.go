package auth

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func session(id string) Session {
	now := time.Now()
	return Session{ID: id, FamilyID: id, UserID: id, TokenHash: HashToken(id), CreatedAt: now, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour), RefreshToken: "private-refresh-token", Roles: []string{"user"}}
}
func testRotation(t *testing.T, store Store, first Session) {
	t.Helper()
	ctx := context.Background()
	if err := store.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	next := first
	next.ID += "-next"
	next.TokenHash = HashToken(next.ID)
	const count = 20
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := store.Rotate(ctx, first.FamilyID, first.TokenHash, next, time.Minute)
			if err == nil && got.ID != next.ID {
				err = ErrInvalidSession
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Rotate(ctx, first.FamilyID, first.TokenHash, next, 0); !errors.Is(err, ErrTokenReuseDetected) {
		t.Fatalf("reuse: %v", err)
	}
	for _, hash := range []string{first.TokenHash, next.TokenHash} {
		got, err := store.Get(ctx, hash)
		if err != nil || got.RevokedAt == nil || got.RevokeReason != "refresh_token_reuse" {
			t.Fatalf("family not revoked: %+v %v", got, err)
		}
	}
}
func TestMemoryStoreRotationAndReuse(t *testing.T) {
	testRotation(t, NewMemoryStore(), session(t.Name()))
}
func TestMemoryStoreIsolationAndLogout(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	a := session("a")
	b := session("b")
	b.UserID = a.UserID
	if err := m.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := m.Create(ctx, b); err != nil {
		t.Fatal(err)
	}
	a.Roles[0] = "changed"
	got, err := m.Get(ctx, a.TokenHash)
	if err != nil || got.Roles[0] != "user" {
		t.Fatal("session aliased", err)
	}
	if err = m.RevokeUser(ctx, a.UserID, "logout"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []Session{a, b} {
		got, err = m.Get(ctx, s.TokenHash)
		if err != nil || got.RevokedAt == nil {
			t.Fatal("session not revoked", err)
		}
	}
}
func TestPostgresStoreRotationAndReuse(t *testing.T) {
	url := os.Getenv("STORETEST_DATABASE_URL")
	if url == "" {
		t.Skip("STORETEST_DATABASE_URL is unset")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	p, err := NewPostgresStore(pool, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s := session(time.Now().Format("20060102150405.000000000"))
	defer pool.Exec(ctx, `DELETE FROM auth_sessions WHERE family_id=$1`, s.FamilyID)
	testRotation(t, p, s)
	var data []byte
	if err = pool.QueryRow(ctx, `SELECT refresh_token FROM auth_sessions WHERE token_hash=$1`, s.TokenHash).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if string(data) == s.RefreshToken {
		t.Fatal("refresh token stored in plaintext")
	}
}
