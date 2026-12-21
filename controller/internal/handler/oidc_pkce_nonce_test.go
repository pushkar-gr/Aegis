package handler

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	oidcPkg "Aegis/controller/internal/oidc"
	"Aegis/controller/internal/repository"
	"Aegis/controller/internal/service"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"
)

type fakeIdP struct {
	srv       *httptest.Server
	mu        sync.Mutex
	challenge string
	nonce     string
}

func (f *fakeIdP) set(challenge, nonce string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.challenge, f.nonce = challenge, nonce
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	f := &fakeIdP{}
	b64 := base64.RawURLEncoding.EncodeToString

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		challenge, nonce := f.challenge, f.nonce
		f.mu.Unlock()

		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if b64(sum[:]) != challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"PKCE verification failed"}`))
			return
		}

		claims, _ := json.Marshal(map[string]any{
			"iss": f.srv.URL, "aud": "test-client", "sub": "subject-1",
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
			"nonce": nonce, "email": "pkce@example.com", "email_verified": true,
		})
		idToken := b64([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64(claims) + "." + b64([]byte("sig"))

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access", "token_type": "Bearer", "id_token": idToken,
		})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

type fakeOIDCEnv struct {
	r        *gin.Engine
	db       *sql.DB
	userRepo repository.UserRepository
	mapping  *oidcPkg.RoleMappingRules
}

func newFakeOIDCEnv(t *testing.T, idp *fakeIdP, tokenLifetime time.Duration) *fakeOIDCEnv {
	t.Helper()
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)
	userRepo, roleRepo := createReposFromDB(t, db)
	authSvc := service.NewAuthService(userRepo, service.AuthConfig{
		JwtAlgorithm: "HS256", JWTKey: []byte("test-secret-key"), TokenLifetime: tokenLifetime,
	})

	mapping := &oidcPkg.RoleMappingRules{DefaultRole: "user"}
	manager := &oidcPkg.OIDCManager{Providers: map[string]*oidcPkg.Provider{
		"fake": {
			Name: "fake",
			Config: &oauth2.Config{
				ClientID: "test-client", ClientSecret: "secret", RedirectURL: "http://localhost/callback",
				Endpoint: oauth2.Endpoint{AuthURL: idp.srv.URL + "/auth", TokenURL: idp.srv.URL + "/token"},
				Scopes:   []string{gooidc.ScopeOpenID, "email"},
			},
			Verifier:    gooidc.NewVerifier(idp.srv.URL, nil, &gooidc.Config{ClientID: "test-client", InsecureSkipSignatureCheck: true}),
			RoleMapping: mapping,
		},
	}}

	h := NewOIDCHandler(manager, authSvc, userRepo, roleRepo)
	r := gin.New()
	r.GET("/api/auth/oidc/login", h.Login)
	r.GET("/api/auth/oidc/callback", h.Callback)
	return &fakeOIDCEnv{r: r, db: db, userRepo: userRepo, mapping: mapping}
}

func newFakeOIDCRouter(t *testing.T, idp *fakeIdP) *gin.Engine {
	t.Helper()
	return newFakeOIDCEnv(t, idp, time.Hour).r
}

func loginRedirect(t *testing.T, r *gin.Engine, provider string) (url.Values, *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login?provider="+provider, nil))
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("login: expected 307, got %d: %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("bad redirect: %v", err)
	}
	return loc.Query(), findCookie(w, oidcStateCookie)
}

func TestOIDCLoginSendsPKCEChallengeAndNonce(t *testing.T) {
	idp := newFakeIdP(t)
	r := newFakeOIDCRouter(t, idp)

	q, _ := loginRedirect(t, r, "fake")
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Errorf("the authorization request must carry an S256 PKCE challenge, got %v", q)
	}
	if q.Get("nonce") == "" {
		t.Error("an OIDC provider must be sent a nonce")
	}
	if q.Get("nonce") == q.Get("state") {
		t.Error("nonce and state must be independent random values")
	}

	q2, _ := loginRedirect(t, r, "fake")
	if q2.Get("code_challenge") == q.Get("code_challenge") || q2.Get("nonce") == q.Get("nonce") {
		t.Error("PKCE verifier and nonce must be generated per login")
	}
}

func TestOIDCLoginUsesPKCEButNoNonceForNonOIDCProvider(t *testing.T) {
	r, _ := newOIDCStateRouter(t)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login?provider=github", nil))
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("bad redirect: %v", err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Errorf("PKCE must be used for every provider, got %v", q)
	}
	if q.Get("nonce") != "" {
		t.Error("there is no ID token to check a nonce against for GitHub, so none should be sent")
	}
}

func TestOIDCCallbackAcceptsMatchingNonceAndPKCE(t *testing.T) {
	idp := newFakeIdP(t)
	r := newFakeOIDCRouter(t, idp)

	q, cookie := loginRedirect(t, r, "fake")
	idp.set(q.Get("code_challenge"), q.Get("nonce"))

	w := callback(r, "state="+url.QueryEscape(q.Get("state"))+"&code=good-code", cookie)
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected the login to succeed (307), got %d: %s", w.Code, w.Body.String())
	}
	if findCookie(w, "token") == nil {
		t.Error("a successful login must set the session cookie")
	}
}

func TestOIDCCallbackRejectsIDTokenWithWrongOrMissingNonce(t *testing.T) {
	cases := map[string]string{
		"nonce from another login": "nonce-of-some-other-login",
		"no nonce in the ID token": "",
	}
	for name, idpNonce := range cases {
		t.Run(name, func(t *testing.T) {
			idp := newFakeIdP(t)
			r := newFakeOIDCRouter(t, idp)

			q, cookie := loginRedirect(t, r, "fake")
			idp.set(q.Get("code_challenge"), idpNonce)

			w := callback(r, "state="+url.QueryEscape(q.Get("state"))+"&code=replayed-code", cookie)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
			}
			if findCookie(w, "token") != nil || findCookie(w, "refresh_token") != nil {
				t.Error("no session may be created for a mismatched nonce")
			}
		})
	}
}

func TestOIDCCallbackFailsWhenPKCEVerifierDoesNotMatchChallenge(t *testing.T) {
	idp := newFakeIdP(t)
	r := newFakeOIDCRouter(t, idp)

	q, cookie := loginRedirect(t, r, "fake")
	idp.set("challenge-for-a-different-verifier", q.Get("nonce"))

	w := callback(r, "state="+url.QueryEscape(q.Get("state"))+"&code=stolen-code", cookie)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
	}
	if findCookie(w, "token") != nil {
		t.Error("no session may be created when the PKCE check fails")
	}
}
