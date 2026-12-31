package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/everything-dies/mechanization-takes-command/platform"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type BFFConfig struct {
	Store                                                             Store
	Signer                                                            *Signer
	OIDC                                                              *OIDCClient
	Prefix, CookieName                                                string
	CookieSecure                                                      bool
	StateSecret                                                       []byte
	AllowedOrigins                                                    []string
	SessionTTL, AbsoluteTTL, InternalJWTTTL, RefreshSkew, GraceWindow time.Duration
	Clock                                                             func() time.Time
}
type BFF struct {
	config   BFFConfig
	mu       sync.Mutex
	families [256]sync.Mutex
	rotated  map[string]rotation
}
type rotation struct {
	token string
	until time.Time
}
type flowState struct {
	State     string `json:"state"`
	Nonce     string `json:"nonce"`
	Verifier  string `json:"code_verifier"`
	ReturnTo  string `json:"return_to"`
	StepUp    bool   `json:"step_up"`
	SessionID string `json:"session_id"`
	Issued    int64  `json:"issued"`
}

func NewBFF(c BFFConfig) (*BFF, error) {
	if c.Store == nil || c.Signer == nil || c.OIDC == nil || len(c.StateSecret) != 32 {
		return nil, errors.New("store, signer, OIDC client and 32-byte state secret required")
	}
	if c.Prefix == "" {
		c.Prefix = "/auth"
	}
	if !strings.HasPrefix(c.Prefix, "/") || strings.HasSuffix(c.Prefix, "/") {
		return nil, errors.New("invalid prefix")
	}
	if c.CookieName == "" {
		c.CookieName = "__Host-mtc_sid"
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 24 * time.Hour
	}
	if c.AbsoluteTTL <= 0 {
		c.AbsoluteTTL = 7 * 24 * time.Hour
	}
	if c.InternalJWTTTL <= 0 {
		c.InternalJWTTTL = 2 * time.Minute
	}
	if c.RefreshSkew <= 0 {
		c.RefreshSkew = 30 * time.Second
	}
	if c.GraceWindow <= 0 {
		c.GraceWindow = 10 * time.Second
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	c.StateSecret = append([]byte(nil), c.StateSecret...)
	return &BFF{config: c, rotated: map[string]rotation{}}, nil
}
func (b *BFF) secure(r *http.Request) bool {
	if b.config.CookieSecure {
		return true
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return !(strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()))
}
func (b *BFF) cookie(w http.ResponseWriter, r *http.Request, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: b.secure(r), SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func (b *BFF) stateName() string { return b.config.CookieName + "_state" }
func (b *BFF) sign(s flowState) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	data := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, b.config.StateSecret)
	mac.Write([]byte(data))
	return data + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
func (b *BFF) readState(r *http.Request) (flowState, error) {
	var s flowState
	c, err := r.Cookie(b.stateName())
	if err != nil {
		return s, err
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		return s, errors.New("bad state")
	}
	mac := hmac.New(sha256.New, b.config.StateSecret)
	mac.Write([]byte(parts[0]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return s, errors.New("bad state signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	age := b.config.Clock().Unix() - s.Issued
	if age < 0 || age > 600 || s.State == "" || s.Nonce == "" || s.Verifier == "" {
		return s, errors.New("expired state")
	}
	return s, nil
}
func safeReturn(s string) bool {
	u, err := url.Parse(s)
	return err == nil && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.HasPrefix(u.Path, "//") && !strings.Contains(u.Path, "\\") && u.Host == "" && !u.IsAbs()
}
func (b *BFF) csrf(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" {
		return site == "same-origin"
	}
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if strings.EqualFold(u.Scheme, scheme) && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	for _, allowed := range b.config.AllowedOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}
func unsafe(r *http.Request) bool {
	return r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" || r.Method == "DELETE"
}
func (b *BFF) family(id string) *sync.Mutex {
	sum := sha256.Sum256([]byte(id))
	return &b.families[sum[0]]
}
func (b *BFF) remember(hash, token string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.config.Clock()
	for h, v := range b.rotated {
		if now.After(v.until) {
			delete(b.rotated, h)
		}
	}
	b.rotated[hash] = rotation{token, now.Add(b.config.GraceWindow)}
}
func (b *BFF) cached(hash string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	v := b.rotated[hash]
	if b.config.Clock().After(v.until) {
		delete(b.rotated, hash)
		return ""
	}
	return v.token
}
func (b *BFF) resolve(w http.ResponseWriter, r *http.Request) (Session, error) {
	c, err := r.Cookie(b.config.CookieName)
	if err != nil {
		return Session{}, err
	}
	hash := HashToken(c.Value)
	s, err := b.config.Store.Get(r.Context(), hash)
	if err != nil {
		return Session{}, err
	}
	lock := b.family(s.FamilyID)
	lock.Lock()
	defer lock.Unlock()
	s, err = b.config.Store.Get(r.Context(), hash)
	if err != nil {
		return Session{}, err
	}
	now := b.config.Clock()
	if s.RevokedAt != nil || !now.Before(s.ExpiresAt) || !now.Before(s.AbsoluteExpiresAt) {
		return Session{}, ErrInvalidSession
	}
	if s.RotatedAt != nil {
		if now.Sub(*s.RotatedAt) > b.config.GraceWindow {
			_, err = b.config.Store.Rotate(r.Context(), s.FamilyID, hash, Session{}, b.config.GraceWindow)
			if err == nil {
				err = ErrInvalidSession
			}
			return Session{}, err
		}
		token := b.cached(hash)
		if token == "" {
			return Session{}, ErrInvalidSession
		}
		s, err = b.config.Store.Get(r.Context(), HashToken(token))
		if err != nil || s.RevokedAt != nil || s.RotatedAt != nil || !now.Before(s.ExpiresAt) || !now.Before(s.AbsoluteExpiresAt) {
			return Session{}, ErrInvalidSession
		}
		b.cookie(w, r, b.config.CookieName, token, 0)
		return s, nil
	}
	if s.RefreshToken != "" && !s.UpstreamExpiresAt.IsZero() && !now.Add(b.config.RefreshSkew).Before(s.UpstreamExpiresAt) {
		tokens, e := b.config.OIDC.Refresh(r.Context(), s.RefreshToken)
		if e != nil {
			return Session{}, e
		}
		if tokens.IDToken != "" {
			id, e := b.config.OIDC.VerifyIDToken(r.Context(), tokens.IDToken, "")
			if e != nil || id.Subject != s.UserID {
				return Session{}, ErrInvalidSession
			}
			s.Tenant = id.Tenant
			s.Roles = id.Roles
			s.Grants = id.Grants
			s.AuthMethods = id.AuthMethods
			s.AuthTime = id.AuthTime
		}
		token, e := randomToken()
		if e != nil {
			return Session{}, e
		}
		id, e := randomToken()
		if e != nil {
			return Session{}, e
		}
		next := s
		next.ID = id
		next.TokenHash = HashToken(token)
		next.AccessToken = tokens.AccessToken
		if tokens.RefreshToken != "" {
			next.RefreshToken = tokens.RefreshToken
		}
		next.UpstreamExpiresAt = now.Add(time.Duration(tokens.ExpiresIn) * time.Second)
		next.ExpiresAt = now.Add(b.config.SessionTTL)
		if next.ExpiresAt.After(next.AbsoluteExpiresAt) {
			next.ExpiresAt = next.AbsoluteExpiresAt
		}
		s, e = b.config.Store.Rotate(r.Context(), s.FamilyID, hash, next, b.config.GraceWindow)
		if e != nil {
			return Session{}, e
		}
		if s.TokenHash != HashToken(token) {
			return Session{}, ErrInvalidSession
		}
		b.remember(hash, token)
		b.cookie(w, r, b.config.CookieName, token, 0)
	}
	return s, nil
}
func (b *BFF) start(w http.ResponseWriter, r *http.Request, step bool, s Session) {
	ret := r.URL.Query().Get("return_to")
	if ret == "" {
		ret = "/"
	}
	if !safeReturn(ret) {
		http.Error(w, "invalid return_to", 400)
		return
	}
	state, e := randomToken()
	if e != nil {
		http.Error(w, "random generation failed", 500)
		return
	}
	nonce, e := randomToken()
	if e != nil {
		http.Error(w, "random generation failed", 500)
		return
	}
	verifier, challenge, e := PKCE()
	if e != nil {
		http.Error(w, "random generation failed", 500)
		return
	}
	f := flowState{state, nonce, verifier, ret, step, s.ID, b.config.Clock().Unix()}
	signed, e := b.sign(f)
	if e != nil {
		http.Error(w, "state failed", 500)
		return
	}
	b.cookie(w, r, b.stateName(), signed, 600)
	u, e := url.Parse(b.config.OIDC.discovery.AuthorizationEndpoint)
	if e != nil {
		http.Error(w, "invalid endpoint", 500)
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", b.config.OIDC.config.ClientID)
	q.Set("redirect_uri", b.config.OIDC.config.RedirectURL)
	scopes := append([]string{"openid"}, b.config.OIDC.config.Scopes...)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if hint := r.URL.Query().Get("login_hint"); hint != "" {
		q.Set("login_hint", hint)
	}
	if step {
		q.Set("max_age", "0")
		if acr := b.config.OIDC.config.StepUpACRValues; acr != "" {
			q.Set("acr_values", acr)
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), 302)
}
func (b *BFF) callback(w http.ResponseWriter, r *http.Request) {
	f, err := b.readState(r)
	b.cookie(w, r, b.stateName(), "", -1)
	if err != nil || r.URL.Query().Get("state") != f.State || r.URL.Query().Get("code") == "" || !safeReturn(f.ReturnTo) {
		http.Error(w, "invalid state", 400)
		return
	}
	tokens, err := b.config.OIDC.ExchangeCode(r.Context(), r.URL.Query().Get("code"), f.Verifier)
	if err != nil {
		http.Error(w, "code exchange failed", 401)
		return
	}
	id, err := b.config.OIDC.VerifyIDToken(r.Context(), tokens.IDToken, f.Nonce)
	if err != nil {
		http.Error(w, "invalid identity", 401)
		return
	}
	now := b.config.Clock()
	token, err := randomToken()
	if err != nil {
		http.Error(w, "random generation failed", 500)
		return
	}
	sid, err := randomToken()
	if err != nil {
		http.Error(w, "random generation failed", 500)
		return
	}
	s := Session{ID: sid, FamilyID: sid, UserID: id.Subject, Tenant: id.Tenant, Roles: id.Roles, Grants: id.Grants, AuthMethods: id.AuthMethods, AuthTime: id.AuthTime, TokenHash: HashToken(token), AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken, CreatedAt: now, ExpiresAt: now.Add(b.config.SessionTTL), AbsoluteExpiresAt: now.Add(b.config.AbsoluteTTL), UpstreamExpiresAt: now.Add(time.Duration(tokens.ExpiresIn) * time.Second)}
	if s.ExpiresAt.After(s.AbsoluteExpiresAt) {
		s.ExpiresAt = s.AbsoluteExpiresAt
	}
	if f.StepUp {
		old, e := b.resolve(w, r)
		if e != nil || old.ID != f.SessionID || old.UserID != id.Subject || id.AuthTime.IsZero() || id.AuthTime.Before(time.Unix(f.Issued-1, 0)) || id.AuthTime.After(now.Add(time.Minute)) {
			http.Error(w, "invalid step-up identity", 401)
			return
		}
		mfa := (platform.Identity{AuthMethods: id.AuthMethods}).HasMFA()
		if !mfa {
			http.Error(w, "step-up required", 403)
			return
		}
		s.FamilyID = old.FamilyID
		s.CreatedAt = old.CreatedAt
		s.AbsoluteExpiresAt = old.AbsoluteExpiresAt
		if s.ExpiresAt.After(s.AbsoluteExpiresAt) {
			s.ExpiresAt = s.AbsoluteExpiresAt
		}
		s, err = b.config.Store.Rotate(r.Context(), old.FamilyID, old.TokenHash, s, b.config.GraceWindow)
		if err == nil && s.TokenHash != HashToken(token) {
			err = ErrInvalidSession
		}
		if err == nil {
			b.remember(old.TokenHash, token)
		}
	} else {
		err = b.config.Store.Create(r.Context(), s)
	}
	if err != nil {
		http.Error(w, "session creation failed", 401)
		return
	}
	b.cookie(w, r, b.config.CookieName, token, 0)
	http.Redirect(w, r, f.ReturnTo, 302)
}
func (b *BFF) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		prefix := b.config.Prefix
		if strings.HasPrefix(path, prefix+"/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if path == prefix+"/login" || path == prefix+"/callback" {
			if r.Method != "GET" {
				w.WriteHeader(405)
				return
			}
			if path == prefix+"/login" {
				b.start(w, r, false, Session{})
			} else {
				b.callback(w, r)
			}
			return
		}
		_, cookieErr := r.Cookie(b.config.CookieName)
		hasCookie := cookieErr == nil
		if hasCookie && unsafe(r) && !b.csrf(r) {
			http.Error(w, "forbidden", 403)
			return
		}
		special := path == prefix+"/step-up" || path == prefix+"/session" || path == prefix+"/logout" || path == prefix+"/logout-all"
		if special {
			expected := "GET"
			if path == prefix+"/logout" || path == prefix+"/logout-all" {
				expected = "POST"
			}
			if r.Method != expected {
				w.WriteHeader(405)
				return
			}
			if expected == "POST" && !b.csrf(r) {
				http.Error(w, "forbidden", 403)
				return
			}
		}
		if !hasCookie {
			if path == prefix+"/session" {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]any{"authenticated": false})
				return
			}
			if special {
				http.Error(w, "unauthenticated", 401)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		s, err := b.resolve(w, r)
		if err != nil {
			b.cookie(w, r, b.config.CookieName, "", -1)
			http.Error(w, "unauthenticated", 401)
			return
		}
		switch path {
		case prefix + "/step-up":
			b.start(w, r, true, s)
			return
		case prefix + "/session":
			mfa := (platform.Identity{AuthMethods: s.AuthMethods}).HasMFA()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			json.NewEncoder(w).Encode(map[string]any{"authenticated": true, "userId": s.UserID, "tenant": s.Tenant, "roles": s.Roles, "amr": s.AuthMethods, "authTime": s.AuthTime, "hasMFA": mfa, "expiresAt": s.ExpiresAt})
			return
		case prefix + "/logout", prefix + "/logout-all":
			if path == prefix+"/logout" {
				err = b.config.Store.RevokeSession(r.Context(), s.ID, "logout")
			} else {
				err = b.config.Store.RevokeUser(r.Context(), s.UserID, "logout_all")
			}
			if err != nil {
				http.Error(w, "logout failed", 500)
				return
			}
			b.cookie(w, r, b.config.CookieName, "", -1)
			w.WriteHeader(204)
			return
		}
		token, err := b.config.Signer.Mint(s, b.config.InternalJWTTTL)
		if err != nil {
			http.Error(w, "token issuance failed", 500)
			return
		}
		r.Header.Del("Authorization")
		r.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
		next.ServeHTTP(w, r)
	})
}
