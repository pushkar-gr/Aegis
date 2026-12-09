package handler

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"Aegis/controller/internal/service"
	"Aegis/controller/internal/utils"

	"github.com/gin-gonic/gin"
)

// setupRefreshFlow creates a user with one refresh token (the start of a token family) and a router
// exposing POST /api/auth/refresh.
func setupRefreshFlow(t *testing.T) (*gin.Engine, *sql.DB, string) {
	t.Helper()
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	hashed, _ := utils.HashPassword("TestPass123!")
	res, err := db.Exec("INSERT INTO users (username, password, role_id, is_active) VALUES (?, ?, 2, 1)", "reuseuser", hashed)
	if err != nil {
		t.Fatalf("Failed to create test user: %v", err)
	}
	userID, _ := res.LastInsertId()

	userRepo, _ := createReposFromDB(t, db)
	token, _ := utils.GenerateSecureToken(32)
	if err := userRepo.CreateRefreshToken(token, int(userID), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Failed to create refresh token: %v", err)
	}

	h := NewAuthHandler(service.NewAuthService(userRepo, service.AuthConfig{
		JwtAlgorithm:  "HS256",
		JWTKey:        []byte("test-secret-key"),
		TokenLifetime: time.Hour,
	}))
	r := gin.New()
	r.POST("/api/auth/refresh", h.RefreshToken)
	return r, db, token
}

func postRefresh(r *gin.Engine, token string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: token})
	r.ServeHTTP(w, req)
	return w
}

func refreshCookieValue(w *httptest.ResponseRecorder) string {
	for _, c := range w.Result().Cookies() {
		if c.Name == "refresh_token" && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func TestRefreshTokenIsRotated(t *testing.T) {
	r, _, t1 := setupRefreshFlow(t)

	w := postRefresh(r, t1)
	if w.Code != http.StatusOK {
		t.Fatalf("first refresh: got %d, body %s", w.Code, w.Body.String())
	}
	t2 := refreshCookieValue(w)
	if t2 == "" || t2 == t1 {
		t.Fatalf("a different refresh token must be issued, got %q", t2)
	}

	if w := postRefresh(r, t2); w.Code != http.StatusOK {
		t.Errorf("the new refresh token must work, got %d", w.Code)
	}
}

func TestRefreshTokenReplayInsideGraceWindowIsRejectedButKeepsSession(t *testing.T) {
	r, _, t1 := setupRefreshFlow(t)

	w := postRefresh(r, t1)
	t2 := refreshCookieValue(w)

	if w := postRefresh(r, t1); w.Code != http.StatusUnauthorized {
		t.Errorf("replayed token: got %d, want 401", w.Code)
	}
	if w := postRefresh(r, t2); w.Code != http.StatusOK {
		t.Errorf("the session must survive a double submit, got %d", w.Code)
	}
}

func TestRefreshTokenReuseRevokesTheSession(t *testing.T) {
	r, db, t1 := setupRefreshFlow(t)

	w := postRefresh(r, t1)
	t2 := refreshCookieValue(w)

	if _, err := db.Exec(`UPDATE refresh_tokens SET used_at = '2000-01-01 00:00:00.000' WHERE used_at IS NOT NULL`); err != nil {
		t.Fatalf("age used tokens: %v", err)
	}

	if w := postRefresh(r, t1); w.Code != http.StatusUnauthorized {
		t.Errorf("reused token: got %d, want 401", w.Code)
	}
	if w := postRefresh(r, t2); w.Code != http.StatusUnauthorized {
		t.Errorf("the whole family must be revoked after a reuse, newest token got %d", w.Code)
	}
}
