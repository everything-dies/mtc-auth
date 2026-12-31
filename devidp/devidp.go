// Package devidp provides a development-only OpenID Connect provider.
package devidp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Config struct {
	Issuer, ClientID, ClientSecret, RedirectURL string
	TokenTTL                                    time.Duration
}
type grant struct {
	user, nonce, challenge, redirect string
	mfa                              bool
	authTime                         time.Time
}
type Provider struct {
	Config         Config
	key            *ecdsa.PrivateKey
	mu             sync.Mutex
	codes, refresh map[string]grant
	calls          atomic.Int64
}

func New(c Config) *Provider {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Provider{Config: c, key: k, codes: map[string]grant{}, refresh: map[string]grant{}}
}
func (p *Provider) RefreshCalls() int64 { return p.calls.Load() }
func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	issuer := strings.TrimRight(p.Config.Issuer, "/")
	if issuer == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		issuer = scheme + "://" + r.Host
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks.json"})
	case "/jwks.json":
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		e := base64.RawURLEncoding
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "dev", "x": e.EncodeToString(p.key.X.FillBytes(make([]byte, 32))), "y": e.EncodeToString(p.key.Y.FillBytes(make([]byte, 32)))}}})
	case "/authorize":
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		q := r.URL.Query()
		redirect := q.Get("redirect_uri")
		u, err := url.Parse(redirect)
		if err != nil || u == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Fragment != "" || p.Config.RedirectURL == "" || redirect != p.Config.RedirectURL || q.Get("client_id") != p.Config.ClientID || p.Config.ClientID == "" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || q.Get("state") == "" || q.Get("nonce") == "" || !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
			http.Error(w, "invalid authorization request", 400)
			return
		}
		user := q.Get("login_hint")
		if user == "" {
			user = "dev-user"
		}
		g := grant{user: user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: redirect, mfa: q.Get("max_age") == "0" || q.Get("acr_values") != "", authTime: time.Now()}
		code := random()
		p.mu.Lock()
		p.codes[code] = g
		p.mu.Unlock()
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	case "/token":
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		id, secret, ok := r.BasicAuth()
		if !ok {
			id = r.Form.Get("client_id")
			secret = r.Form.Get("client_secret")
		}
		if id != p.Config.ClientID || secret != p.Config.ClientSecret || id == "" {
			http.Error(w, "invalid client", 401)
			return
		}
		var g grant
		p.mu.Lock()
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			code := r.Form.Get("code")
			var exists bool
			g, exists = p.codes[code]
			delete(p.codes, code)
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !exists || len(r.Form.Get("code_verifier")) < 43 || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.Form.Get("redirect_uri") != g.redirect {
				p.mu.Unlock()
				http.Error(w, "invalid grant", 400)
				return
			}
		case "refresh_token":
			p.calls.Add(1)
			token := r.Form.Get("refresh_token")
			var exists bool
			g, exists = p.refresh[token]
			delete(p.refresh, token)
			if !exists {
				p.mu.Unlock()
				http.Error(w, "invalid grant", 400)
				return
			}
			g.nonce = ""
		default:
			p.mu.Unlock()
			http.Error(w, "unsupported grant", 400)
			return
		}
		refresh := random()
		p.refresh[refresh] = g
		p.mu.Unlock()
		ttl := p.Config.TokenTTL
		if ttl <= 0 {
			ttl = time.Hour
		}
		now := time.Now()
		amr := []string{"pwd"}
		if g.mfa {
			amr = append(amr, "otp")
		}
		claims := jwt.MapClaims{"iss": issuer, "sub": g.user, "aud": p.Config.ClientID, "exp": now.Add(ttl).Unix(), "iat": now.Unix(), "nonce": g.nonce, "auth_time": g.authTime.Unix(), "amr": amr, "tenant": "dev", "roles": []string{"user"}}
		t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		t.Header["kid"] = "dev"
		signed, err := t.SignedString(p.key)
		if err != nil {
			http.Error(w, "signing failed", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id_token": signed, "access_token": random(), "refresh_token": refresh, "token_type": "Bearer", "expires_in": int(ttl.Seconds())})
	default:
		http.NotFound(w, r)
	}
}
