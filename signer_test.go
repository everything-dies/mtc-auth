package auth

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSigner(t *testing.T) {
	signer, err := NewSigner(nil, "issuer", "audience", "key")
	if err != nil {
		t.Fatal(err)
	}
	s := session("user")
	s.AuthMethods = []string{"otp"}
	s.AuthTime = time.Now()
	token, err := signer.Mint(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := signer.TokenVerifier().Verify(context.Background(), token)
	if err != nil || id.UserID != s.UserID || !id.HasMFA() {
		t.Fatalf("identity: %+v %v", id, err)
	}
	other, _ := NewSigner(nil, "issuer", "audience", "key")
	if _, err = other.Verify(context.Background(), token); err == nil {
		t.Fatal("accepted foreign signature")
	}
	r := httptest.NewRecorder()
	signer.JWKSHandler().ServeHTTP(r, httptest.NewRequest("GET", "/", nil))
	if r.Code != 200 {
		t.Fatalf("JWKS: %d", r.Code)
	}
}
