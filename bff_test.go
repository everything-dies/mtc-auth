package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/everything-dies/mechanization-takes-command/factory"
	"github.com/everything-dies/mechanization-takes-command/platform"
	"github.com/everything-dies/mechanization-takes-command/platform/fake"
	"github.com/everything-dies/mtc-auth/devidp"
)

type testStore struct{ platform.Store }

func (testStore) Transaction(_ context.Context, _ platform.TxOptions, work func(platform.Tx) error) error {
	return work(nil)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

type testEnv struct {
	server   *httptest.Server
	provider *devidp.Provider
	client   *http.Client
	signer   *Signer
	store    *MemoryStore
	bff      *BFF
}

func setup(t *testing.T, ttl, skew, grace time.Duration) *testEnv {
	t.Helper()
	frontend := httptest.NewUnstartedServer(nil)
	url := "http://" + frontend.Listener.Addr().String()
	provider := devidp.New(devidp.Config{ClientID: "client", ClientSecret: "secret", RedirectURL: url + "/auth/callback", TokenTTL: ttl})
	idp := httptest.NewServer(provider)
	t.Cleanup(idp.Close)
	oidc, err := NewOIDCClient(t.Context(), OIDCConfig{Issuer: idp.URL, ClientID: "client", ClientSecret: "secret", RedirectURL: url + "/auth/callback", StepUpACRValues: "mfa"})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(nil, "internal", "service", "key")
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	bff, err := NewBFF(BFFConfig{Store: store, Signer: signer, OIDC: oidc, StateSecret: []byte("12345678901234567890123456789012"), CookieName: "sid", RefreshSkew: skew, GraceWindow: grace})
	if err != nil {
		t.Fatal(err)
	}
	service, err := factory.Build(platform.Dependencies{Store: testStore{}, Clock: realClock{}, Logger: &fake.Logger{}, AccessAuditor: &fake.AccessAuditor{}, Tokens: signer}, func(runtime *factory.Runtime, service *factory.Service) error {
		return factory.Serve(runtime, service, factory.Endpoint[struct{}, struct{}, string]{Name: "clinical", Route: "GET /clinical", ReadOnly: true, RequireMFA: true, MaxAuthAge: 10 * time.Minute, Validate: func(struct{}) error { return nil }, Authorize: func(platform.Identity, struct{}, struct{}) error { return nil }, Steps: func(context.Context, factory.Env, struct{}, struct{}) (string, error) { return "ok", nil }})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = service.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Stop(context.Background()) })
	mux := http.NewServeMux()
	mux.Handle("/clinical", service.HTTP)
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer direct" {
			w.Write([]byte("direct"))
			return
		}
		if _, err := signer.Verify(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); err != nil {
			http.Error(w, "bad token", 401)
			return
		}
		w.Write([]byte("ok"))
	})
	frontend.Config.Handler = bff.Handler(mux)
	frontend.Start()
	t.Cleanup(frontend.Close)
	jar, _ := cookiejar.New(nil)
	return &testEnv{frontend, provider, &http.Client{Jar: jar}, signer, store, bff}
}
func (e *testEnv) request(t *testing.T, method, path string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, e.server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}
func (e *testEnv) login(t *testing.T) {
	t.Helper()
	r := e.request(t, "GET", "/auth/login?return_to=/protected", nil)
	defer r.Body.Close()
	if r.StatusCode != 200 {
		b, _ := io.ReadAll(r.Body)
		t.Fatalf("login %d %s", r.StatusCode, b)
	}
}
func TestLoginStepUpAndPassThrough(t *testing.T) {
	e := setup(t, time.Hour, time.Second, time.Second)
	e.login(t)
	res := e.request(t, "GET", "/auth/session", nil)
	data, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || strings.Contains(string(data), "token") || !strings.Contains(string(data), `"authenticated":true`) {
		t.Fatalf("session %d %s", res.StatusCode, data)
	}
	res = e.request(t, "GET", "/clinical", nil)
	var problem struct {
		Code string `json:"code"`
	}
	json.NewDecoder(res.Body).Decode(&problem)
	res.Body.Close()
	if res.StatusCode != 403 || problem.Code != "step_up_required" {
		t.Fatalf("clinical %d %+v", res.StatusCode, problem)
	}
	res = e.request(t, "GET", "/auth/step-up?return_to=/clinical", nil)
	defer res.Body.Close()
	if res.StatusCode != 200 {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("stepup %d %s", res.StatusCode, body)
	}
	req, _ := http.NewRequest("GET", e.server.URL+"/protected", nil)
	req.Header.Set("Authorization", "Bearer direct")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "direct" {
		t.Fatalf("bearer %s", body)
	}
}
func TestRefreshStormAndReuse(t *testing.T) {
	e := setup(t, time.Hour, time.Second, 100*time.Millisecond)
	e.login(t)
	e.bff.config.RefreshSkew = 2 * time.Hour
	u := e.server.URL
	req, _ := http.NewRequest("GET", u, nil)
	old := e.client.Jar.Cookies(req.URL)[0]
	const count = 20
	results := make(chan *http.Response, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", u+"/protected", nil)
			req.AddCookie(old)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			results <- res
		}()
	}
	wg.Wait()
	close(results)
	var rotated *http.Cookie
	for res := range results {
		if res.StatusCode != 200 {
			t.Errorf("status %d", res.StatusCode)
		}
		for _, c := range res.Cookies() {
			if c.Name == "sid" {
				rotated = c
			}
		}
		res.Body.Close()
	}
	if e.provider.RefreshCalls() != 1 || rotated == nil {
		t.Fatalf("refreshes=%d cookie=%v", e.provider.RefreshCalls(), rotated)
	}
	time.Sleep(150 * time.Millisecond)
	for _, c := range []*http.Cookie{old, rotated} {
		req, _ := http.NewRequest("GET", u+"/protected", nil)
		req.AddCookie(c)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatalf("replay status %d", res.StatusCode)
		}
	}
}
func TestCSRFAndLogoutAll(t *testing.T) {
	e := setup(t, time.Hour, time.Second, time.Second)
	e.login(t)
	req, _ := http.NewRequest("GET", e.server.URL, nil)
	first := e.client.Jar.Cookies(req.URL)[0]
	e.login(t)
	second := e.client.Jar.Cookies(req.URL)[0]
	for _, tc := range []struct {
		headers map[string]string
		status  int
	}{{map[string]string{"Sec-Fetch-Site": "cross-site"}, 403}, {map[string]string{"Origin": "https://evil.example"}, 403}, {map[string]string{"Sec-Fetch-Site": "same-origin"}, 200}} {
		res := e.request(t, "POST", "/protected", tc.headers)
		res.Body.Close()
		if res.StatusCode != tc.status {
			t.Errorf("csrf %v status %d", tc.headers, res.StatusCode)
		}
	}
	res := e.request(t, "POST", "/auth/logout-all", map[string]string{"Sec-Fetch-Site": "same-origin"})
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatal(res.StatusCode)
	}
	for _, c := range []*http.Cookie{first, second} {
		req, _ := http.NewRequest("GET", e.server.URL+"/protected", nil)
		req.AddCookie(c)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatalf("logout %d", res.StatusCode)
		}
	}
}

func TestRejectInvalidStateAndRedirect(t *testing.T) {
	e := setup(t, time.Hour, time.Second, time.Second)
	for _, path := range []string{"/auth/login?return_to=https%3A%2F%2Fevil.example", "/auth/login?return_to=%2F%2Fevil.example", "/auth/login?return_to=%2F%252Fevil.example", "/auth/callback?state=bad&code=bad"} {
		res := e.request(t, "GET", path, nil)
		res.Body.Close()
		if res.StatusCode != 400 {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
}
