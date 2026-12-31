package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type OIDCConfig struct {
	Issuer, ClientID, ClientSecret, RedirectURL string
	Scopes                                      []string
	HTTPClient                                  *http.Client
	StepUpACRValues                             string
}
type OIDCClient struct {
	config    OIDCConfig
	discovery struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
	}
	mu   sync.Mutex
	keys map[string]any
}
type OIDCIdentity struct {
	Subject, Tenant string
	Roles           []string
	Grants          map[string][]string
	AuthMethods     []string
	AuthTime        time.Time
}
type OIDCTokens struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

func NewOIDCClient(ctx context.Context, c OIDCConfig) (*OIDCClient, error) {
	if c.Issuer == "" || c.ClientID == "" || c.RedirectURL == "" {
		return nil, errors.New("issuer, client ID and redirect URL required")
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	o := &OIDCClient{config: c}
	if err := o.getJSON(ctx, strings.TrimRight(c.Issuer, "/")+"/.well-known/openid-configuration", &o.discovery); err != nil {
		return nil, err
	}
	if o.discovery.Issuer != c.Issuer || o.discovery.AuthorizationEndpoint == "" || o.discovery.TokenEndpoint == "" || o.discovery.JWKSURI == "" {
		return nil, errors.New("invalid discovery document")
	}
	return o, nil
}
func (o *OIDCClient) getJSON(ctx context.Context, endpoint string, v any) error {
	r, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return err
	}
	res, err := o.config.HTTPClient.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("OIDC HTTP status %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(v)
}
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func PKCE() (string, string, error) {
	v, err := randomToken()
	if err != nil {
		return "", "", err
	}
	h := sha256.Sum256([]byte(v))
	return v, base64.RawURLEncoding.EncodeToString(h[:]), nil
}
func (o *OIDCClient) token(ctx context.Context, v url.Values) (OIDCTokens, error) {
	v.Set("client_id", o.config.ClientID)
	v.Set("redirect_uri", o.config.RedirectURL)
	r, err := http.NewRequestWithContext(ctx, "POST", o.discovery.TokenEndpoint, strings.NewReader(v.Encode()))
	if err != nil {
		return OIDCTokens{}, err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if o.config.ClientSecret != "" {
		r.SetBasicAuth(o.config.ClientID, o.config.ClientSecret)
	}
	res, err := o.config.HTTPClient.Do(r)
	if err != nil {
		return OIDCTokens{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return OIDCTokens{}, fmt.Errorf("token endpoint status %d", res.StatusCode)
	}
	var t OIDCTokens
	err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&t)
	if err == nil && (t.AccessToken == "" || t.ExpiresIn <= 0) {
		err = errors.New("invalid token response")
	}
	return t, err
}
func (o *OIDCClient) ExchangeCode(ctx context.Context, code, verifier string) (OIDCTokens, error) {
	return o.token(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}})
}
func (o *OIDCClient) Refresh(ctx context.Context, token string) (OIDCTokens, error) {
	return o.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
}
func (o *OIDCClient) loadKeys(ctx context.Context) error {
	var data struct {
		Keys []struct{ Kty, Kid, Crv, X, Y, N, E, Alg, Use string } `json:"keys"`
	}
	if err := o.getJSON(ctx, o.discovery.JWKSURI, &data); err != nil {
		return err
	}
	keys := map[string]any{}
	dec := base64.RawURLEncoding.DecodeString
	for _, k := range data.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		switch k.Kty {
		case "EC":
			x, e1 := dec(k.X)
			y, e2 := dec(k.Y)
			if e1 != nil || e2 != nil || len(x) != 32 || len(y) != 32 || k.Crv != "P-256" || (k.Alg != "" && k.Alg != "ES256") {
				continue
			}
			key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			if key.Curve.IsOnCurve(key.X, key.Y) {
				keys[k.Kid] = key
			}
		case "RSA":
			n, e1 := dec(k.N)
			e, e2 := dec(k.E)
			if e1 != nil || e2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 || (k.Alg != "" && k.Alg != "RS256") {
				continue
			}
			exp := new(big.Int).SetBytes(e).Int64()
			if exp < 3 || exp%2 == 0 {
				continue
			}
			keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp)}
		}
	}
	o.keys = keys
	return nil
}
func (o *OIDCClient) VerifyIDToken(ctx context.Context, raw, nonce string) (OIDCIdentity, error) {
	var c struct {
		jwt.RegisteredClaims
		Nonce    string              `json:"nonce"`
		Tenant   string              `json:"tenant"`
		Roles    []string            `json:"roles"`
		Grants   map[string][]string `json:"tenant_grants"`
		AMR      []string            `json:"amr"`
		AuthTime *jwt.NumericDate    `json:"auth_time"`
	}
	parse := func() error {
		_, err := jwt.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
			kid, _ := t.Header["kid"].(string)
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.keys == nil {
				if err := o.loadKeys(ctx); err != nil {
					return nil, err
				}
			}
			key := o.keys[kid]
			if key == nil {
				if err := o.loadKeys(ctx); err != nil {
					return nil, err
				}
				key = o.keys[kid]
			}
			if key == nil {
				return nil, errors.New("unknown signing key")
			}
			return key, nil
		}, jwt.WithValidMethods([]string{"ES256", "RS256"}), jwt.WithIssuer(o.config.Issuer), jwt.WithAudience(o.config.ClientID), jwt.WithExpirationRequired())
		return err
	}
	if err := parse(); err != nil {
		return OIDCIdentity{}, err
	}
	if c.Subject == "" || (nonce != "" && c.Nonce != nonce) {
		return OIDCIdentity{}, errors.New("invalid ID token claims")
	}
	id := OIDCIdentity{Subject: c.Subject, Tenant: c.Tenant, Roles: c.Roles, Grants: c.Grants, AuthMethods: c.AMR}
	if c.AuthTime != nil {
		id.AuthTime = c.AuthTime.Time
	}
	return id, nil
}
