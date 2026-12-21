package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	oidcPkg "Aegis/controller/internal/oidc"
	"Aegis/controller/internal/service"

	"github.com/gin-gonic/gin"
)

func newOIDCStateRouter(t *testing.T) (*gin.Engine, *OIDCHandler) {
	t.Helper()
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	userRepo, roleRepo := createReposFromDB(t, db)
	authSvc := service.NewAuthService(userRepo, service.AuthConfig{
		JwtAlgorithm: "HS256", JWTKey: []byte("test-secret-key"), TokenLifetime: time.Hour,
	})
	manager, err := oidcPkg.NewOIDCManager(context.Background(), "", "",
		"test-github-client", "test-github-secret", "http://localhost/callback", `{"default_role": "user"}`)
	if err != nil {
		t.Fatalf("Failed to create OIDC manager: %v", err)
	}

	h := NewOIDCHandler(manager, authSvc, userRepo, roleRepo)
	r := gin.New()
	r.GET("/api/auth/oidc/login", h.Login)
	r.GET("/api/auth/oidc/callback", h.Callback)
	return r, h
}

func findCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func startLogin(t *testing.T, r *gin.Engine) (state string, cookie *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login?provider=github", nil))
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("login: expected 307, got %d", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("bad redirect: %v", err)
	}
	state = loc.Query().Get("state")
	cookie = findCookie(w, oidcStateCookie)
	if state == "" || cookie == nil {
		t.Fatalf("login must set a state and an %s cookie (state=%q cookie=%v)", oidcStateCookie, state, cookie)
	}
	return state, cookie
}

func callback(r *gin.Engine, query string, cookie *http.Cookie) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?"+query, nil)
	if cookie != nil {
		req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	r.ServeHTTP(w, req)
	return w
}

func TestOIDCLoginSetsEncryptedStateCookie(t *testing.T) {
	r, h := newOIDCStateRouter(t)
	state, c := startLogin(t, r)

	if c.Value == "" || c.Value == state || strings.Contains(c.Value, state) {
		t.Error("the cookie must be an opaque sealed blob, not the plain state")
	}
	flow, err := openOIDCFlow(h.stateKey, c.Value, time.Now())
	if err != nil {
		t.Fatalf("the cookie must open with the handler's key: %v", err)
	}
	if flow.State != state || flow.Provider != "github" || flow.Verifier == "" {
		t.Errorf("the sealed flow must carry the state, provider and PKCE verifier, got %+v", flow)
	}
	if !c.HttpOnly || !c.Secure {
		t.Error("the state cookie must be HttpOnly and Secure")
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Error("the state cookie must be SameSite=Lax: the provider redirects back cross-site, which would drop a Strict cookie")
	}
	if c.Path != "/api/auth/oidc" {
		t.Errorf("the state cookie must be scoped to the callback, got Path=%q", c.Path)
	}
	if c.MaxAge <= 0 || c.MaxAge > 600 {
		t.Errorf("the state cookie must be short-lived, got Max-Age=%d", c.MaxAge)
	}
}

func TestOIDCCallbackRejectsStateWithoutMatchingCookie(t *testing.T) {
	r, h := newOIDCStateRouter(t)
	attackerState, attackerCookie := startLogin(t, r)
	_, victimsOwnCookie := startLogin(t, r)

	expired, err := sealOIDCFlow(h.stateKey, oidcFlow{State: attackerState, Provider: "github", Expires: time.Now().Add(-time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(attackerCookie.Value)
	if tampered[len(tampered)-1] == 'A' {
		tampered[len(tampered)-1] = 'B'
	} else {
		tampered[len(tampered)-1] = 'A'
	}
	otherKey, err := sealOIDCFlow([]byte("0123456789abcdef0123456789abcdef"), oidcFlow{State: attackerState, Provider: "github", Expires: time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]*http.Cookie{
		"no cookie at all":              nil,
		"cookie from a different login": victimsOwnCookie,
		"empty cookie":                  {Name: oidcStateCookie, Value: ""},
		"garbage cookie":                {Name: oidcStateCookie, Value: "not-a-sealed-blob"},
		"tampered cookie":               {Name: oidcStateCookie, Value: string(tampered)},
		"expired cookie":                {Name: oidcStateCookie, Value: expired},
		"sealed with another key":       {Name: oidcStateCookie, Value: otherKey},
	}
	for name, ck := range cases {
		t.Run(name, func(t *testing.T) {
			w := callback(r, "state="+url.QueryEscape(attackerState)+"&code=attacker-code", ck)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Invalid or expired state") {
				t.Fatalf("expected 400 invalid state, got %d: %s", w.Code, w.Body.String())
			}
			if findCookie(w, "token") != nil || findCookie(w, "refresh_token") != nil {
				t.Error("no session cookie may be issued")
			}
			if findCookie(w, oidcStateCookie) != nil {
				t.Error("a rejected callback must leave the victim's own state cookie alone")
			}
		})
	}
}

func TestOIDCCallbackAcceptsMatchingCookieAndClearsIt(t *testing.T) {
	r, _ := newOIDCStateRouter(t)
	state, c := startLogin(t, r)

	w := callback(r, "state="+url.QueryEscape(state), c)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Code parameter missing") {
		t.Fatalf("a matching cookie must pass the state check, got %d: %s", w.Code, w.Body.String())
	}
	cleared := findCookie(w, oidcStateCookie)
	if cleared == nil || cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Error("the state cookie must be cleared once it has been used")
	}
}

func TestOIDCLoginCanFinishOnAnotherInstance(t *testing.T) {
	first, _ := newOIDCStateRouter(t)
	second, _ := newOIDCStateRouter(t)

	state, c := startLogin(t, first)
	w := callback(second, "state="+url.QueryEscape(state), c)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Code parameter missing") {
		t.Fatalf("another instance must accept the login, got %d: %s", w.Code, w.Body.String())
	}
}

func TestSealOpenOIDCFlowRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	in := oidcFlow{State: "s", Provider: "p", Verifier: "v", Nonce: "n", Expires: time.Now().Add(time.Minute).Unix()}

	a, err := sealOIDCFlow(key, in)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := sealOIDCFlow(key, in)
	if a == b {
		t.Error("sealing must be randomized")
	}
	out, err := openOIDCFlow(key, a, time.Now())
	if err != nil || out != in {
		t.Fatalf("round trip failed: %+v %v", out, err)
	}
	if _, err := openOIDCFlow(key, a, time.Now().Add(2*time.Minute)); err == nil {
		t.Error("an expired flow must be refused")
	}
}
