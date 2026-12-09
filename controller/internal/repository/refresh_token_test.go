package repository

import (
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"
)

// A timestamp far enough in the past to be outside the reuse grace window.
const longAgo = "2000-01-01 00:00:00.000"

func newTokenTestRepo(t *testing.T) (UserRepository, *sql.DB) {
	t.Helper()
	db := newMigratedDB(t)
	mustExec(t, db, `INSERT INTO users (id, username, password, role_id) VALUES (1, 'tokuser', 'x', 3), (2, 'other', 'x', 3)`)
	repo, err := NewUserRepository(db)
	if err != nil {
		t.Fatalf("NewUserRepository: %v", err)
	}
	return repo, db
}

func mustCreateToken(t *testing.T, repo UserRepository, token string, userID int) {
	t.Helper()
	if err := repo.CreateRefreshToken(token, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateRefreshToken(%q): %v", token, err)
	}
}

func mustRotate(t *testing.T, repo UserRepository, oldToken, newToken string) int {
	t.Helper()
	uid, err := repo.RotateRefreshToken(oldToken, newToken, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("RotateRefreshToken(%q -> %q): %v", oldToken, newToken, err)
	}
	return uid
}

func tokenRows(t *testing.T, db *sql.DB, token string) int {
	t.Helper()
	return mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ?`, hashRefreshToken(token))
}

func tokenFamily(t *testing.T, db *sql.DB, token string) string {
	t.Helper()
	return mustString(t, db, `SELECT family_id FROM refresh_tokens WHERE token = ?`, hashRefreshToken(token))
}

// ageUsedTokens pretends every already-used token was used long ago (outside the grace window).
func ageUsedTokens(t *testing.T, db *sql.DB) {
	t.Helper()
	mustExec(t, db, `UPDATE refresh_tokens SET used_at = ? WHERE used_at IS NOT NULL`, longAgo)
}

func TestRefreshTokenIsStoredHashed(t *testing.T) {
	repo, db := newTokenTestRepo(t)

	const tok = "plain-refresh-token"
	mustCreateToken(t, repo, tok, 1)

	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ?`, tok); n != 0 {
		t.Error("the raw token must never be stored")
	}
	if n := tokenRows(t, db, tok); n != 1 {
		t.Error("the SHA-256 of the token must be stored")
	}
	if fam := tokenFamily(t, db, tok); len(fam) != 32 {
		t.Errorf("a new login must start a token family, got family_id %q", fam)
	}
}

func TestEachLoginStartsItsOwnFamily(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "login-1", 1)
	mustCreateToken(t, repo, "login-2", 1)

	if tokenFamily(t, db, "login-1") == tokenFamily(t, db, "login-2") {
		t.Error("two logins must not share a token family")
	}
}

func TestRotateRefreshToken(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "t1", 1)

	if uid := mustRotate(t, repo, "t1", "t2"); uid != 1 {
		t.Errorf("rotation returned user %d, want 1", uid)
	}

	if tokenFamily(t, db, "t1") != tokenFamily(t, db, "t2") {
		t.Error("the successor must join the family of the token it replaces")
	}
	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ? AND used_at IS NOT NULL`, hashRefreshToken("t1")); n != 1 {
		t.Error("the rotated token must be kept and marked as used (needed to detect reuse)")
	}
	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ? AND used_at IS NULL`, hashRefreshToken("t2")); n != 1 {
		t.Error("the new token must be unused")
	}

	mustRotate(t, repo, "t2", "t3")
}

func TestRotateRefreshTokenUnknownAndExpired(t *testing.T) {
	repo, db := newTokenTestRepo(t)

	if _, err := repo.RotateRefreshToken("never-issued", "x", time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token: got %v, want ErrNotFound", err)
	}

	if err := repo.CreateRefreshToken("expired", 1, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.RotateRefreshToken("expired", "x", time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired token: got %v, want ErrNotFound", err)
	}
	if n := tokenRows(t, db, "x"); n != 0 {
		t.Error("a failed rotation must not leave a successor behind")
	}
}

func TestRotateRefreshTokenReplayInsideGraceWindowDoesNotRevoke(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "t1", 1)
	mustRotate(t, repo, "t1", "t2")

	_, err := repo.RotateRefreshToken("t1", "t3", time.Now().Add(time.Hour))
	if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrRefreshTokenReused) {
		t.Fatalf("replay inside the grace window: got %v, want plain ErrNotFound", err)
	}
	if n := tokenRows(t, db, "t3"); n != 0 {
		t.Error("the rejected replay must not create a token")
	}
	mustRotate(t, repo, "t2", "t4")
}

func TestRotateRefreshTokenReuseRevokesWholeFamily(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "t1", 1)
	mustRotate(t, repo, "t1", "t2")
	mustRotate(t, repo, "t2", "t3")
	ageUsedTokens(t, db)

	uid, err := repo.RotateRefreshToken("t1", "t4", time.Now().Add(time.Hour))
	if !errors.Is(err, ErrRefreshTokenReused) {
		t.Fatalf("replaying an old rotated token: got %v, want ErrRefreshTokenReused", err)
	}
	if uid != 1 {
		t.Errorf("reuse error must carry the user ID for logging, got %d", uid)
	}

	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE user_id = 1`); n != 0 {
		t.Errorf("the whole family, including the newest token, must be revoked; %d rows left", n)
	}
	if _, err := repo.RotateRefreshToken("t3", "t5", time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("the newest token must be dead after a reuse: got %v", err)
	}
}

func TestRotateRefreshTokenReuseOnlyRevokesItsOwnFamily(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "a1", 1)
	mustCreateToken(t, repo, "b1", 1)
	mustCreateToken(t, repo, "other1", 2)
	mustRotate(t, repo, "a1", "a2")
	ageUsedTokens(t, db)

	if _, err := repo.RotateRefreshToken("a1", "a3", time.Now().Add(time.Hour)); !errors.Is(err, ErrRefreshTokenReused) {
		t.Fatalf("got %v, want ErrRefreshTokenReused", err)
	}

	mustRotate(t, repo, "b1", "b2")
	if n := tokenRows(t, db, "other1"); n != 1 {
		t.Error("another user's token must be untouched")
	}
}

func TestRotateRefreshTokenUsedButExpiredIsNotReuse(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "t1", 1)
	mustRotate(t, repo, "t1", "t2")
	ageUsedTokens(t, db)
	mustExec(t, db, `UPDATE refresh_tokens SET expires_at = ? WHERE token = ?`, longAgo, hashRefreshToken("t1"))

	if _, err := repo.RotateRefreshToken("t1", "t3", time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrRefreshTokenReused) {
		t.Fatalf("an expired used token: got %v, want plain ErrNotFound", err)
	}
	if n := tokenRows(t, db, "t2"); n != 1 {
		t.Error("an expired old token must not revoke the live family")
	}
}

func TestRotateRefreshTokenConcurrentUseOnlyOneWins(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "shared", 1)

	const workers = 8
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		successes int
		failures  []error
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := repo.RotateRefreshToken("shared", "next-"+string(rune('a'+i)), time.Now().Add(time.Hour))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else {
				failures = append(failures, err)
			}
		}(i)
	}
	wg.Wait()

	if successes != 1 {
		t.Fatalf("exactly one concurrent rotation may succeed, got %d (failures: %v)", successes, failures)
	}
	for _, err := range failures {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("losing rotations must fail with ErrNotFound (no revocation inside the grace window), got %v", err)
		}
	}
	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE user_id = 1`); n != 2 {
		t.Errorf("expected the used token plus one successor, found %d rows", n)
	}
}

func TestRevokeRefreshTokenFamilyEndsOnlyThatSession(t *testing.T) {
	repo, db := newTokenTestRepo(t)

	mustCreateToken(t, repo, "phone-1", 1)
	mustRotate(t, repo, "phone-1", "phone-2")
	mustCreateToken(t, repo, "laptop-1", 1)
	mustCreateToken(t, repo, "other-1", 2)

	if err := repo.RevokeRefreshTokenFamily("phone-1"); err != nil {
		t.Fatalf("RevokeRefreshTokenFamily: %v", err)
	}
	for _, tok := range []string{"phone-1", "phone-2"} {
		if n := tokenRows(t, db, tok); n != 0 {
			t.Errorf("%s must be revoked", tok)
		}
	}
	for _, tok := range []string{"laptop-1", "other-1"} {
		if n := tokenRows(t, db, tok); n != 1 {
			t.Errorf("%s belongs to another session and must survive", tok)
		}
	}
}

func TestRevokeRefreshTokenFamilyUnknownTokenIsNoop(t *testing.T) {
	repo, db := newTokenTestRepo(t)
	mustCreateToken(t, repo, "keep", 1)

	if err := repo.RevokeRefreshTokenFamily("never-issued"); err != nil {
		t.Fatalf("an unknown token must not be an error: %v", err)
	}
	if n := tokenRows(t, db, "keep"); n != 1 {
		t.Error("an unknown token must not revoke anything")
	}
}
