# mtc-auth

Browser authentication for MTC services. The BFF keeps upstream tokens in a server-side session and supplies a short-lived internal JWT to MTC. Non-cookie requests pass through unchanged.

## Setup

Register an OIDC client with a fixed callback URL, for example `https://app.example.com/auth/callback`. Create an OIDC client, session store, signer and BFF during startup:

```go
import (
    "context"
    "crypto/ecdsa"

    auth "github.com/everything-dies/mtc-auth"
    "github.com/everything-dies/mechanization-takes-command/platform"
    "github.com/everything-dies/mechanization-takes-command/platform/host"
)

func configure(ctx context.Context, signingKey *ecdsa.PrivateKey, stateSecret []byte) (host.Settings, platform.Tokens, error) {
    oidc, err := auth.NewOIDCClient(ctx, auth.OIDCConfig{
        Issuer: "https://identity.example.com", ClientID: "browser-client",
        ClientSecret: "CLIENT_SECRET", RedirectURL: "https://app.example.com/auth/callback",
        Scopes: []string{"profile", "offline_access"}, StepUpACRValues: "mfa",
    })
    if err != nil { return host.Settings{}, nil, err }
    signer, err := auth.NewSigner(signingKey, "mtc-auth", "mtc-service", "key-1")
    if err != nil { return host.Settings{}, nil, err }
    bff, err := auth.NewBFF(auth.BFFConfig{
        Store: auth.NewMemoryStore(), Signer: signer, OIDC: oidc,
        StateSecret: stateSecret, CookieSecure: true,
    })
    if err != nil { return host.Settings{}, nil, err }
    return host.Settings{WrapHandler: bff.Handler}, signer.TokenVerifier(), nil
}
```

Configure the MTC dependencies' `Tokens` with `signer.TokenVerifier()` when they share a process, or configure the service to verify the signer's JWKS at a separately mounted `signer.JWKSHandler()`. Persist the signing key and keep the client secret and 32-byte random state secret in a secret manager. The example uses `MemoryStore`, which loses sessions on restart. For persistence, use `NewPostgresStore(pool, key)` with a separate stable 32-byte encryption key and call `Migrate(ctx)` before serving. Refresh tokens are encrypted at rest; protect database access and backups as well.

Use HTTPS in production and explicitly set `CookieSecure: true`. If false, cookies are non-secure only for loopback or localhost requests; other hosts still receive Secure cookies. For plain HTTP local tests, use a cookie name without the `__Host-` prefix, such as `sid`. The default prefix is `/auth`, cookie name is `__Host-mtc_sid`, session TTL is 24 hours, absolute TTL is 7 days, internal JWT TTL is 2 minutes, refresh skew is 30 seconds, and rotation grace is 10 seconds. Set `AllowedOrigins` to exact trusted origins when browser requests originate elsewhere. A reverse proxy must preserve the correct request host and scheme for same-origin checks.

Refresh coalescing and the mapping needed to return a rotated cookie to concurrent requests live in the BFF process. Run one BFF instance or provide affinity for a session family; separate instances do not coordinate upstream refreshes. An upstream refresh failure requires a new login. Internal JWTs already issued remain valid until their short expiry, so immediate revocation applies to new BFF requests, not JWTs already delivered downstream.

## Browser flow

* Navigate to `GET /auth/login?return_to=/relative/path`; only relative paths are accepted. Optional `login_hint` selects a development user.
* `GET /auth/session` reports authentication, user ID, tenant, roles, authentication methods and time, MFA status, and expiry. It never returns upstream tokens.
* On a `403` with `code: "step_up_required"`, navigate to `GET /auth/step-up?return_to=/relative/path` and retry after the redirect.
* Send `POST /auth/logout` to revoke the current session family, or `POST /auth/logout-all` to revoke all sessions for the user. Both require same-origin fetch metadata or an accepted Origin.

Unsafe requests carrying a session cookie require `Sec-Fetch-Site: same-origin`, or, when that header is absent, a matching `Origin` or an exact `AllowedOrigins` entry. Cross-site and same-site fetch metadata are rejected. Set up CORS separately if needed.

Generate the MTC TypeScript client with `go tool mtc -ts-client` and configure cookies:

```ts
const client = createClient({ baseUrl: "https://app.example.com", credentials: "include" });
```

The generated `onAuthChallenge` hook can handle a step-up challenge and retry once after the user completes authentication. Avoid supplying `getToken` for cookie-based calls.

## Development identity provider

`devidp.New(devidp.Config{ClientID: "dev", ClientSecret: "dev-secret", RedirectURL: "http://localhost:8080/auth/callback"})` returns an `http.Handler`. Serve it with `http.ListenAndServe("localhost:8081", provider)` and use `http://localhost:8081` as the issuer. The provider derives its issuer from the request unless `Config.Issuer` is set. Its accounts, keys, authorization codes and refresh tokens exist only in memory. `login_hint` chooses a user; step-up adds an OTP authentication method. It is for local development and tests only.

## Verification

Run `go test -race -count=1 ./...` and `go vet ./...`. Set `STORETEST_DATABASE_URL` to run the PostgreSQL integration test.

## Formal Concurrency Verification

[`specs/tla/RefreshFamily.tla`](specs/tla/RefreshFamily.tla) models one family with bounded token generations, concurrent refreshes, grace expiration, replay, logout, and token expiration. `RefreshFamily.cfg` checks its safety invariants and, under weak fairness, eventual completion of started refreshes. Run TLC with the configuration in `specs/tla`.

`TestRefreshFamilyExhaustiveModel` explores the corresponding bounded state graph in Go and reports the state and transition counts. `TestRefreshFamilyTraceValidation` checks selected concurrent MemoryStore and, when `STORETEST_DATABASE_URL` is set, PostgreSQL executions against model transitions and observed stored sessions. The existing BFF refresh-storm test exercises in-process coalescing.

These are bounded checks and sampled traces, not a proof of implementation refinement. The model assumes a single login creates a fresh family, abstracts time and upstream refresh, and does not model creation of another session with a previously revoked family ID or coordination between BFF instances. It does not check every possible database schedule.
