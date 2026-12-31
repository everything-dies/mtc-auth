package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var Migrations embed.FS

type PostgresStore struct {
	pool *pgxpool.Pool
	aead cipher.AEAD
}

func NewPostgresStore(pool *pgxpool.Pool, key []byte) (*PostgresStore, error) {
	if pool == nil || len(key) != 32 {
		return nil, errors.New("pool and 32-byte encryption key required")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &PostgresStore{pool, aead}, nil
}
func (p *PostgresStore) Migrate(ctx context.Context) error {
	b, err := Migrations.ReadFile("migrations/00001_auth_sessions.sql")
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, string(b))
	return err
}
func (p *PostgresStore) seal(s Session) ([]byte, []byte, error) {
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	encrypted := p.aead.Seal(nonce, nonce, []byte(s.RefreshToken), []byte(s.ID))
	s.RefreshToken = ""
	b, err := json.Marshal(s)
	return b, encrypted, err
}
func (p *PostgresStore) scan(row pgx.Row) (Session, error) {
	var b, encrypted []byte
	var rotated, revoked *time.Time
	var reason string
	if err := row.Scan(&b, &encrypted, &rotated, &revoked, &reason); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Session{}, ErrNotFound
		}
		return Session{}, err
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil {
		return Session{}, err
	}
	if len(encrypted) < p.aead.NonceSize() {
		return Session{}, ErrInvalidSession
	}
	clear, err := p.aead.Open(nil, encrypted[:p.aead.NonceSize()], encrypted[p.aead.NonceSize():], []byte(s.ID))
	if err != nil {
		return Session{}, err
	}
	s.RefreshToken = string(clear)
	s.RotatedAt = rotated
	s.RevokedAt = revoked
	s.RevokeReason = reason
	return s, nil
}

const selectSession = `SELECT data, refresh_token, rotated_at, revoked_at, revoke_reason FROM auth_sessions `

func (p *PostgresStore) insert(ctx context.Context, tx pgx.Tx, s Session) error {
	b, enc, err := p.seal(s)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO auth_sessions (id,family_id,user_id,token_hash,parent_hash,data,refresh_token,rotated_at,revoked_at,revoke_reason) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, s.ID, s.FamilyID, s.UserID, s.TokenHash, s.ParentHash, b, enc, s.RotatedAt, s.RevokedAt, s.RevokeReason)
	return err
}
func (p *PostgresStore) Create(ctx context.Context, s Session) error {
	if !validSession(s) || s.RotatedAt != nil || s.RevokedAt != nil {
		return ErrInvalidSession
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, s.FamilyID); err != nil {
		return err
	}
	var anyRow, anyRevoked bool
	if err = tx.QueryRow(ctx, `SELECT count(*) > 0, COALESCE(bool_or(revoked_at IS NOT NULL), false) FROM auth_sessions WHERE family_id=$1`, s.FamilyID).Scan(&anyRow, &anyRevoked); err != nil {
		return err
	}
	if anyRevoked {
		return ErrSessionRevoked
	}
	if anyRow {
		return ErrInvalidSession
	}
	if err = p.insert(ctx, tx, s); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (p *PostgresStore) Get(ctx context.Context, hash string) (Session, error) {
	return p.scan(p.pool.QueryRow(ctx, selectSession+`WHERE token_hash=$1`, hash))
}
func (p *PostgresStore) Rotate(ctx context.Context, family, oldHash string, next Session, grace time.Duration) (Session, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return Session{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, family); err != nil {
		return Session{}, err
	}
	old, err := p.scan(tx.QueryRow(ctx, selectSession+`WHERE family_id=$1 AND token_hash=$2 FOR UPDATE`, family, oldHash))
	if err != nil {
		return Session{}, err
	}
	now := time.Now().UTC()
	if old.RevokedAt != nil || (old.RotatedAt != nil && (grace <= 0 || now.Sub(*old.RotatedAt) > grace)) {
		if _, err = tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=$2,revoke_reason='refresh_token_reuse' WHERE family_id=$1`, family, now); err != nil {
			return Session{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return Session{}, err
		}
		return Session{}, ErrTokenReuseDetected
	}
	if !now.Before(old.ExpiresAt) || !now.Before(old.AbsoluteExpiresAt) {
		return Session{}, ErrInvalidSession
	}
	if old.RotatedAt != nil {
		s, err := p.scan(tx.QueryRow(ctx, selectSession+`WHERE family_id=$1 AND parent_hash=$2 AND revoked_at IS NULL`, family, oldHash))
		if err != nil {
			return Session{}, err
		}
		if s.RotatedAt != nil || !now.Before(s.ExpiresAt) || !now.Before(s.AbsoluteExpiresAt) {
			return Session{}, ErrInvalidSession
		}
		return s, nil
	}
	if !validSession(next) || !now.Before(next.ExpiresAt) || !now.Before(next.AbsoluteExpiresAt) || next.FamilyID != family || next.UserID != old.UserID || next.AbsoluteExpiresAt.After(old.AbsoluteExpiresAt) || next.RotatedAt != nil || next.RevokedAt != nil {
		return Session{}, ErrInvalidSession
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_sessions SET rotated_at=$2 WHERE token_hash=$1`, oldHash, now); err != nil {
		return Session{}, err
	}
	next.ParentHash = oldHash
	if err = p.insert(ctx, tx, next); err != nil {
		return Session{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Session{}, err
	}
	return cloneSession(next), nil
}
func (p *PostgresStore) RevokeSession(ctx context.Context, id, reason string) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var family string
	err = tx.QueryRow(ctx, `SELECT family_id FROM auth_sessions WHERE id=$1`, id).Scan(&family)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, family); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now(),revoke_reason=$2 WHERE family_id=$1 AND revoked_at IS NULL`, family, reason); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (p *PostgresStore) RevokeUser(ctx context.Context, user, reason string) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT id FROM auth_sessions WHERE user_id=$1 ORDER BY id FOR UPDATE`, user)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now(),revoke_reason=$2 WHERE user_id=$1 AND revoked_at IS NULL`, user, reason); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
