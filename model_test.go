package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Token zero is absent; the remaining values are bounded generation numbers.
type familyState struct {
	active, grace                       uint8
	graceExpired, used, issued, expired uint8
	revoked, replayed                   bool
	flights                             [2]uint8
}
type familyEvent struct {
	kind string
	arg  uint8
}
type familyStep struct {
	event familyEvent
	state familyState
}

func bit(n uint8) uint8     { return 1 << n }
func has(set, n uint8) bool { return n != 0 && set&bit(n) != 0 }
func familyNext(s familyState) []familyStep {
	var out []familyStep
	add := func(kind string, arg uint8, n familyState) { out = append(out, familyStep{familyEvent{kind, arg}, n}) }
	if s.issued == 0 && !s.revoked {
		n := s
		n.active = 1
		n.issued = bit(1)
		add("login", 0, n)
	}
	if s.issued != 0 && !s.revoked {
		n := s
		n.active = 0
		n.revoked = true
		add("logout", 0, n)
	}
	if s.active != 0 && !s.revoked {
		n := s
		n.expired |= bit(n.active)
		n.active = 0
		add("expire", 0, n)
	}
	for t := uint8(0); t < 2; t++ {
		token := s.flights[t]
		if token == 0 && s.active != 0 && !s.revoked {
			n := s
			n.flights[t] = s.active
			add("start", t, n)
		}
		if token != 0 {
			n := s
			n.flights[t] = 0
			switch {
			case s.revoked:
			case has(s.used, token) && has(s.graceExpired, token):
				n.revoked = true
				n.active = 0
				n.replayed = true
			case token == s.active && !has(s.expired, token) && s.issued != 0 && s.issued != 30:
				n.used |= bit(token)
				n.grace = token
				n.active++
				n.issued |= bit(n.active)
			}
			add("complete", t, n)
		}
	}
	for token := uint8(1); token <= 4; token++ {
		if has(s.used, token) && !has(s.graceExpired, token) {
			n := s
			n.graceExpired |= bit(token)
			add("grace", token, n)
		}
		if !s.revoked && has(s.used, token) && has(s.graceExpired, token) {
			n := s
			n.revoked = true
			n.active = 0
			n.replayed = true
			add("replay", token, n)
		}
	}
	return out
}
func familyInvariant(s familyState) error {
	if s.active > 4 || s.grace > 4 || s.issued & ^uint8(30) != 0 || s.used & ^s.issued != 0 || s.graceExpired & ^s.used != 0 || s.expired & ^s.issued != 0 {
		return fmt.Errorf("invalid state types: %+v", s)
	}
	if s.revoked && s.active != 0 {
		return errors.New("revoked family has an active token")
	}
	if s.active != 0 && (!has(s.issued, s.active) || has(s.used, s.active)) {
		return errors.New("invalid active token")
	}
	if s.replayed && !s.revoked {
		return errors.New("replay did not revoke family")
	}
	if has(s.expired, s.active) {
		return errors.New("expired active token")
	}
	return nil
}
func familyTransition(s familyState, e familyEvent) (familyState, bool) {
	for _, step := range familyNext(s) {
		if step.event == e {
			return step.state, true
		}
	}
	return familyState{}, false
}
func TestRefreshFamilyExhaustiveModel(t *testing.T) {
	initial := familyState{}
	seen := map[familyState]bool{initial: true}
	queue := []familyState{initial}
	transitions := 0
	for head := 0; head < len(queue); head++ {
		s := queue[head]
		if err := familyInvariant(s); err != nil {
			t.Fatalf("state %+v: %v", s, err)
		}
		steps := familyNext(s)
		for tab, token := range s.flights {
			if token != 0 {
				if _, ok := familyTransition(s, familyEvent{"complete", uint8(tab)}); !ok {
					t.Fatalf("pending refresh cannot complete: %+v", s)
				}
			}
		}
		if len(steps) == 0 && !s.revoked && s.active != 0 {
			t.Fatalf("live family deadlocked: %+v", s)
		}
		for _, step := range steps {
			transitions++
			if s.revoked && (!step.state.revoked || step.state.issued != s.issued) {
				t.Fatalf("revoked family changed: %+v -> %+v", s, step)
			}
			if err := familyInvariant(step.state); err != nil {
				t.Fatalf("%+v -> %+v: %v", s, step, err)
			}
			if !seen[step.state] {
				seen[step.state] = true
				queue = append(queue, step.state)
			}
		}
	}
	t.Logf("reachable states: %d; transitions: %d", len(seen), transitions)
}

type traceEvent struct {
	event         familyEvent
	before, after familyState
}
type familyTrace struct {
	state  familyState
	events []traceEvent
}

func (tr *familyTrace) apply(t *testing.T, e familyEvent) {
	t.Helper()
	next, ok := familyTransition(tr.state, e)
	if !ok {
		t.Fatalf("invalid trace event %+v from %+v", e, tr.state)
	}
	if err := familyInvariant(next); err != nil {
		t.Fatal(err)
	}
	tr.events = append(tr.events, traceEvent{e, tr.state, next})
	tr.state = next
}
func traceStoreState(t *testing.T, store Store, sessions []Session, state familyState) {
	t.Helper()
	ctx := context.Background()
	for i, s := range sessions {
		got, err := store.Get(ctx, s.TokenHash)
		if !has(state.issued, uint8(i+1)) {
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("unexpected token %d: %+v %v", i+1, got, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if (got.RevokedAt != nil) != state.revoked || (got.RotatedAt != nil) != has(state.used, uint8(i+1)) {
			t.Fatalf("token %d inconsistent with trace: %+v, %+v", i+1, got, state)
		}
	}
}
func testFamilyTrace(t *testing.T, store Store, first Session) {
	t.Helper()
	ctx := context.Background()
	next := first
	next.ID += "-next"
	next.TokenHash = HashToken(next.ID)
	sessions := []Session{first, next}
	var tr familyTrace
	if err := store.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	tr.apply(t, familyEvent{"login", 0})
	traceStoreState(t, store, sessions, tr.state)
	for i := uint8(0); i < 2; i++ {
		tr.apply(t, familyEvent{"start", i})
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := store.Rotate(ctx, first.FamilyID, first.TokenHash, next, time.Minute)
			if err == nil && got.TokenHash != next.TokenHash {
				err = errors.New("wrong successor")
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
	for i := uint8(0); i < 2; i++ {
		tr.apply(t, familyEvent{"complete", i})
	}
	traceStoreState(t, store, sessions, tr.state)
	// A zero grace duration deterministically places the replay outside grace.
	tr.apply(t, familyEvent{"grace", 1})
	if _, err := store.Rotate(ctx, first.FamilyID, first.TokenHash, Session{}, 0); !errors.Is(err, ErrTokenReuseDetected) {
		t.Fatalf("replay: %v", err)
	}
	tr.apply(t, familyEvent{"replay", 1})
	traceStoreState(t, store, sessions, tr.state)
	t.Logf("validated %d modeled trace events", len(tr.events))
}
func testGraceRace(t *testing.T, store Store, first Session) {
	t.Helper()
	ctx := context.Background()
	next := first
	next.ID += "-next"
	next.TokenHash = HashToken(next.ID)
	var tr familyTrace
	if err := store.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	tr.apply(t, familyEvent{"login", 0})
	tr.apply(t, familyEvent{"start", 0})
	tr.apply(t, familyEvent{"start", 1})
	if _, err := store.Rotate(ctx, first.FamilyID, first.TokenHash, next, time.Minute); err != nil {
		t.Fatal(err)
	}
	tr.apply(t, familyEvent{"complete", 0})
	traceStoreState(t, store, []Session{first, next}, tr.state)
	tr.apply(t, familyEvent{"grace", 1})
	if _, err := store.Rotate(ctx, first.FamilyID, first.TokenHash, next, 0); !errors.Is(err, ErrTokenReuseDetected) {
		t.Fatalf("late refresh: %v", err)
	}
	tr.apply(t, familyEvent{"complete", 1})
	traceStoreState(t, store, []Session{first, next}, tr.state)
}

func testLogoutRace(t *testing.T, store Store, first Session) {
	t.Helper()
	ctx := context.Background()
	next := first
	next.ID += "-next"
	next.TokenHash = HashToken(next.ID)
	var tr familyTrace
	if err := store.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	tr.apply(t, familyEvent{"login", 0})
	tr.apply(t, familyEvent{"start", 0})
	start := make(chan struct{})
	rotate := make(chan error, 1)
	logout := make(chan error, 1)
	go func() {
		<-start
		_, err := store.Rotate(ctx, first.FamilyID, first.TokenHash, next, time.Minute)
		rotate <- err
	}()
	go func() { <-start; logout <- store.RevokeUser(ctx, first.UserID, "logout_all") }()
	close(start)
	rerr, lerr := <-rotate, <-logout
	if lerr != nil {
		t.Fatal(lerr)
	}
	if rerr == nil {
		tr.apply(t, familyEvent{"complete", 0})
		tr.apply(t, familyEvent{"logout", 0})
	} else if errors.Is(rerr, ErrTokenReuseDetected) {
		tr.apply(t, familyEvent{"logout", 0})
		tr.apply(t, familyEvent{"complete", 0})
	} else {
		t.Fatalf("rotate: %v", rerr)
	}
	traceStoreState(t, store, []Session{first, next}, tr.state)
}
func testRevokedFamilyCreateRejected(t *testing.T, store Store, first Session) {
	t.Helper()
	ctx := context.Background()
	if err := store.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeFamily(ctx, first.FamilyID, "logout"); err != nil {
		t.Fatal(err)
	}
	resurrect := first
	resurrect.ID = first.ID + "-resurrect"
	resurrect.TokenHash = HashToken("tok-" + resurrect.ID)
	resurrect.RefreshToken = "refresh-" + resurrect.ID
	if err := store.Create(ctx, resurrect); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("expected ErrSessionRevoked on revoked family reuse, got %v", err)
	}
}
func TestRefreshFamilyTraceValidation(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		s := NewMemoryStore()
		testFamilyTrace(t, s, session(t.Name()+"-replay"))
		testLogoutRace(t, s, session(t.Name()+"-logout"))
		testGraceRace(t, s, session(t.Name()+"-grace"))
		testRevokedFamilyCreateRejected(t, s, session(t.Name()+"-revoked-create"))
	})
	t.Run("postgres", func(t *testing.T) {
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
		store, err := NewPostgresStore(pool, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		if err = store.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		prefix := fmt.Sprintf("trace-%d", time.Now().UnixNano())
		a, b, c, d := session(prefix+"-replay"), session(prefix+"-logout"), session(prefix+"-grace"), session(prefix+"-revoked-create")
		defer pool.Exec(ctx, `DELETE FROM auth_sessions WHERE family_id = ANY($1)`, []string{a.FamilyID, b.FamilyID, c.FamilyID, d.FamilyID})
		testFamilyTrace(t, store, a)
		testLogoutRace(t, store, b)
		testGraceRace(t, store, c)
		testRevokedFamilyCreateRejected(t, store, d)
	})
}
