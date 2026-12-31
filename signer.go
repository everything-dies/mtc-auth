package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/everything-dies/mechanization-takes-command/platform"
	"github.com/golang-jwt/jwt/v5"
)

type Signer struct {
	key                     *ecdsa.PrivateKey
	issuer, audience, keyID string
}
type tokenClaims struct {
	jwt.RegisteredClaims
	SessionID   string              `json:"sid"`
	Tenant      string              `json:"tenant"`
	Roles       []string            `json:"roles"`
	Grants      map[string][]string `json:"tenant_grants"`
	AuthMethods []string            `json:"amr"`
	AuthTime    *jwt.NumericDate    `json:"auth_time,omitempty"`
}

func NewSigner(key *ecdsa.PrivateKey, issuer, audience, keyID string) (*Signer, error) {
	if issuer == "" || audience == "" || keyID == "" {
		return nil, errors.New("issuer, audience and key ID are required")
	}
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
	}
	if key.Curve != elliptic.P256() || key.D == nil || key.X == nil || key.Y == nil || !key.Curve.IsOnCurve(key.X, key.Y) {
		return nil, errors.New("valid P-256 signing key required")
	}
	return &Signer{key, issuer, audience, keyID}, nil
}
func (s *Signer) Mint(session Session, ttl time.Duration) (string, error) {
	if strings.TrimSpace(session.UserID) == "" {
		return "", ErrInvalidSession
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	now := time.Now()
	c := tokenClaims{RegisteredClaims: jwt.RegisteredClaims{Issuer: s.issuer, Subject: session.UserID, Audience: jwt.ClaimStrings{s.audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(ttl))}, SessionID: session.ID, Tenant: session.Tenant, Roles: session.Roles, Grants: session.Grants, AuthMethods: session.AuthMethods}
	if !session.AuthTime.IsZero() {
		c.AuthTime = jwt.NewNumericDate(session.AuthTime)
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, c)
	t.Header["kid"] = s.keyID
	return t.SignedString(s.key)
}
func (s *Signer) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		enc := base64.RawURLEncoding
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": s.keyID, "x": enc.EncodeToString(s.key.X.FillBytes(make([]byte, 32))), "y": enc.EncodeToString(s.key.Y.FillBytes(make([]byte, 32)))}}})
	})
}
func (s *Signer) TokenVerifier() platform.Tokens { return s }
func (s *Signer) Verify(ctx context.Context, raw string) (platform.Identity, error) {
	if ctx.Err() != nil {
		return platform.Identity{}, platform.ErrUnavailable
	}
	var c tokenClaims
	_, err := jwt.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
		if t.Header["kid"] != s.keyID {
			return nil, errors.New("unknown key")
		}
		return &s.key.PublicKey, nil
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer(s.issuer), jwt.WithAudience(s.audience), jwt.WithExpirationRequired())
	if err != nil || strings.TrimSpace(c.Subject) == "" || c.Tenant == platform.EveryTenant {
		return platform.Identity{}, platform.ErrUnauthenticated
	}
	for tenant, grants := range c.Grants {
		if tenant == "" || tenant == platform.EveryTenant {
			return platform.Identity{}, platform.ErrUnauthenticated
		}
		for _, g := range grants {
			if g != "read" && g != "write" {
				return platform.Identity{}, platform.ErrUnauthenticated
			}
		}
	}
	id := platform.Identity{SessionID: strings.TrimSpace(c.SessionID), UserID: c.Subject, Tenant: c.Tenant, Roles: c.Roles, Grants: c.Grants, AuthMethods: c.AuthMethods}
	if c.AuthTime != nil {
		id.AuthTime = c.AuthTime.UTC()
	}
	return id, nil
}
