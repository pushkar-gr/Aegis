package handler

import (
	"Aegis/controller/internal/middleware"
	"Aegis/controller/internal/repository"
	"Aegis/controller/internal/service"
	"Aegis/controller/internal/utils"
	"bytes"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// sessionFixture is a user with two sessions (token families), and bystander with one.
type sessionFixture struct {
	db       *sql.DB
	userRepo repository.UserRepository
	userID   int
	other    int
	phone    string
	laptop   string
}

func newSessionFixture(t *testing.T, username string) *sessionFixture {
	t.Helper()
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	hashed, _ := utils.HashPassword("OldPass123!")
	ids := map[string]int{}
	for _, name := range []string{username, "bystander"} {
		res, err := db.Exec("INSERT INTO users (username, password, role_id, is_active) VALUES (?, ?, 2, 1)", name, hashed)
		if err != nil {
			t.Fatalf("create user %s: %v", name, err)
		}
		id, _ := res.LastInsertId()
		ids[name] = int(id)
	}
	userRepo, _ := createReposFromDB(t, db)

	f := &sessionFixture{db: db, userRepo: userRepo, userID: ids[username], other: ids["bystander"]}
	f.phone, _ = utils.GenerateSecureToken(32)
	f.laptop, _ = utils.GenerateSecureToken(32)
	other, _ := utils.GenerateSecureToken(32)
	for tok, uid := range map[string]int{f.phone: f.userID, f.laptop: f.userID, other: f.other} {
		if err := userRepo.CreateRefreshToken(tok, uid, time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("create refresh token: %v", err)
		}
	}
	return f
}

func (f *sessionFixture) tokenCount(t *testing.T, userID int) int {
	t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE user_id = ?`, userID).Scan(&n); err != nil {
		t.Fatalf("count tokens: %v", err)
	}
	return n
}

func (f *sessionFixture) authHandler() *AuthHandler {
	return NewAuthHandler(service.NewAuthService(f.userRepo, service.AuthConfig{
		JwtAlgorithm:  "HS256",
		JWTKey:        []byte("test-secret-key"),
		TokenLifetime: time.Hour,
	}))
}

func (f *sessionFixture) userHandler(t *testing.T) *UserHandler {
	t.Helper()
	svcRepo, err := createServiceRepo(t, f.db)
	if err != nil {
		t.Fatalf("service repo: %v", err)
	}
	return NewUserHandler(service.NewUserService(f.userRepo, svcRepo))
}

func TestLogoutRevokesSessionFromRefreshCookieAlone(t *testing.T) {
	f := newSessionFixture(t, "logoutuser")
	r := gin.New()
	r.POST("/api/auth/logout", f.authHandler().Logout)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: f.phone})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if n := f.tokenCount(t, f.userID); n != 1 {
		t.Errorf("only the session that logged out must be revoked, %d token(s) left for the user", n)
	}
	if n := f.tokenCount(t, f.other); n != 1 {
		t.Error("another user's session must be untouched")
	}

	paths := map[string]bool{}
	for _, c := range w.Result().Cookies() {
		if c.Name == "refresh_token" && c.Value == "" && c.MaxAge < 0 {
			paths[c.Path] = true
		}
	}
	if !paths["/api/auth"] || !paths["/api/auth/refresh"] {
		t.Errorf("expected refresh cookie cleared for /api/auth and the legacy /api/auth/refresh, got %v", paths)
	}
}

func TestLogoutWithUnknownRefreshCookieStillSucceeds(t *testing.T) {
	f := newSessionFixture(t, "logoutuser")
	r := gin.New()
	r.POST("/api/auth/logout", f.authHandler().Logout)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "garbage"})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if n := f.tokenCount(t, f.userID); n != 2 {
		t.Errorf("a garbage cookie must not revoke anything, %d token(s) left", n)
	}
}

func TestRefreshCookieIsScopedToAuthAndExpiresLegacyPath(t *testing.T) {
	r, _, token := setupRefreshFlow(t)
	w := postRefresh(r, token)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh failed: %d", w.Code)
	}

	var current, legacyCleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name != "refresh_token" {
			continue
		}
		switch {
		case c.Path == "/api/auth" && c.Value != "":
			current = true
		case c.Path == "/api/auth/refresh" && c.Value == "" && c.MaxAge < 0:
			legacyCleared = true
		}
	}
	if !current {
		t.Error("the new refresh cookie must use Path=/api/auth so that logout receives it")
	}
	if !legacyCleared {
		t.Error("the old Path=/api/auth/refresh cookie must be expired, or it would be sent first and look like a replay")
	}
}

func TestPasswordChangeRevokesAllSessions(t *testing.T) {
	f := newSessionFixture(t, "pwchange")
	r := gin.New()
	r.POST("/api/auth/password", func(c *gin.Context) {
		c.Set(middleware.UsernameKey, "pwchange")
	}, f.authHandler().UpdatePassword)

	post := func(old string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/auth/password",
			bytes.NewReader([]byte(`{"old_password":"`+old+`","new_password":"NewPass456!"}`)))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	if w := post("WrongPass123!"); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong old password: expected 401, got %d", w.Code)
	}
	if n := f.tokenCount(t, f.userID); n != 2 {
		t.Fatalf("a rejected password change must not revoke sessions, %d left", n)
	}

	if w := post("OldPass123!"); w.Code != http.StatusOK {
		t.Fatalf("password change: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if n := f.tokenCount(t, f.userID); n != 0 {
		t.Errorf("a stolen refresh cookie must not survive a password change, %d token(s) left", n)
	}
	if n := f.tokenCount(t, f.other); n != 1 {
		t.Error("another user's session must be untouched")
	}
}

func TestAdminPasswordResetRevokesTargetSessions(t *testing.T) {
	f := newSessionFixture(t, "resetme")
	r := gin.New()
	r.POST("/api/users/:id/reset-password", func(c *gin.Context) {
		c.Set(middleware.UsernameKey, "adminuser")
	}, f.userHandler(t).ResetPassword)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/users/"+strconv.Itoa(f.userID)+"/reset-password",
		bytes.NewReader([]byte(`{"password":"NewPass456!"}`)))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if n := f.tokenCount(t, f.userID); n != 0 {
		t.Errorf("sessions opened with the old password must be revoked, %d left", n)
	}
	if n := f.tokenCount(t, f.other); n != 1 {
		t.Error("another user's session must be untouched")
	}
}

func TestRoleChangeRevokesTargetSessions(t *testing.T) {
	f := newSessionFixture(t, "rolechange")
	r := gin.New()
	r.PUT("/api/users/:id/role", func(c *gin.Context) {
		c.Set(middleware.UsernameKey, "adminuser")
	}, f.userHandler(t).UpdateRole)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/users/"+strconv.Itoa(f.userID)+"/role",
		bytes.NewReader([]byte(`{"role_id":1}`)))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if n := f.tokenCount(t, f.userID); n != 0 {
		t.Errorf("sessions issued under the old role must be revoked, %d left", n)
	}
	if n := f.tokenCount(t, f.other); n != 1 {
		t.Error("another user's session must be untouched")
	}
}
