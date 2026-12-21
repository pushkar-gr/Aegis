package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"Aegis/controller/internal/models"

	"github.com/golang-jwt/jwt/v5"
)

// oidcLogin performs one complete SSO login against the fake provider.
func oidcLogin(t *testing.T, env *fakeOIDCEnv, idp *fakeIdP) *httptest.ResponseRecorder {
	t.Helper()
	q, cookie := loginRedirect(t, env.r, "fake")
	idp.set(q.Get("code_challenge"), q.Get("nonce"))
	return callback(env.r, "state="+url.QueryEscape(q.Get("state"))+"&code=good-code", cookie)
}

func accessClaims(t *testing.T, w *httptest.ResponseRecorder) *models.Claims {
	t.Helper()
	c := findCookie(w, "token")
	if c == nil || c.Value == "" {
		t.Fatalf("no access token cookie in the response (status %d: %s)", w.Code, w.Body.String())
	}
	claims := &models.Claims{}
	if _, _, err := jwt.NewParser().ParseUnverified(c.Value, claims); err != nil {
		t.Fatalf("access token does not parse: %v", err)
	}
	return claims
}

func (e *fakeOIDCEnv) dbRole(t *testing.T) string {
	t.Helper()
	var role string
	err := e.db.QueryRow(`SELECT r.name FROM users u JOIN roles r ON r.id = u.role_id WHERE u.email = 'pkce@example.com'`).Scan(&role)
	if err != nil {
		t.Fatalf("read role: %v", err)
	}
	return role
}

func (e *fakeOIDCEnv) refreshTokenCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens`).Scan(&n); err != nil {
		t.Fatalf("count tokens: %v", err)
	}
	return n
}

func TestOIDCAccessTokenUsesConfiguredLifetime(t *testing.T) {
	idp := newFakeIdP(t)
	env := newFakeOIDCEnv(t, idp, 60*time.Second)

	w := oidcLogin(t, env, idp)
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	claims := accessClaims(t, w)
	left := time.Until(claims.ExpiresAt.Time)
	if left <= 0 || left > 65*time.Second {
		t.Errorf("an SSO access token must live as long as the configured 60s, not an hour; it expires in %s", left)
	}
	if claims.Provider != "fake" {
		t.Errorf("provider claim = %q, want fake", claims.Provider)
	}
}

func TestOIDCRoleFollowsIdentityProviderOnEveryLogin(t *testing.T) {
	idp := newFakeIdP(t)
	env := newFakeOIDCEnv(t, idp, time.Minute)

	w := oidcLogin(t, env, idp)
	if got := accessClaims(t, w).Role; got != "user" || env.dbRole(t) != "user" {
		t.Fatalf("first login: claim=%q db=%q, want user/user", got, env.dbRole(t))
	}
	if env.refreshTokenCount(t) != 1 {
		t.Fatal("expected one session after the first login")
	}

	oidcLogin(t, env, idp)
	if env.refreshTokenCount(t) != 2 {
		t.Errorf("an unchanged role must not revoke sessions, got %d token(s)", env.refreshTokenCount(t))
	}

	env.mapping.DefaultRole = "admin"
	w = oidcLogin(t, env, idp)
	if got := accessClaims(t, w).Role; got != "admin" {
		t.Errorf("token role = %q, want admin", got)
	}
	if got := env.dbRole(t); got != "admin" {
		t.Errorf("database role = %q, want admin (it must be synced, not only the token claim)", got)
	}
	if n := env.refreshTokenCount(t); n != 1 {
		t.Errorf("sessions issued under the old role must be revoked, only the new one may remain; got %d", n)
	}

	env.mapping.DefaultRole = "user"
	w = oidcLogin(t, env, idp)
	if got, db := accessClaims(t, w).Role, env.dbRole(t); got != "user" || db != "user" {
		t.Errorf("after demotion claim=%q db=%q, want user/user", got, db)
	}
}

func TestOIDCNeverAssignsOrChangesRoot(t *testing.T) {
	idp := newFakeIdP(t)
	env := newFakeOIDCEnv(t, idp, time.Minute)

	env.mapping.DefaultRole = "root"
	w := oidcLogin(t, env, idp)
	if w.Code != http.StatusForbidden || findCookie(w, "token") != nil {
		t.Fatalf("a mapping to root must be refused, got %d: %s", w.Code, w.Body.String())
	}

	env.mapping.DefaultRole = "user"
	if w := oidcLogin(t, env, idp); w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("setup login failed: %d", w.Code)
	}
	if _, err := env.db.Exec(`UPDATE users SET role_id = (SELECT id FROM roles WHERE name = 'root') WHERE email = 'pkce@example.com'`); err != nil {
		t.Fatalf("promote: %v", err)
	}
	w = oidcLogin(t, env, idp)
	if got := accessClaims(t, w).Role; got != "root" || env.dbRole(t) != "root" {
		t.Errorf("a root account must not be changed by SSO: claim=%q db=%q", got, env.dbRole(t))
	}
}
