package repository

import (
	"errors"
	"testing"
	"time"
)

func TestRefreshTokenExpiryIsTimezoneIndependent(t *testing.T) {
	zones := map[string]*time.Location{
		"UTC":        time.UTC,
		"IST(+5:30)": time.FixedZone("IST", 5*3600+1800),
		"EST(-5:00)": time.FixedZone("EST", -5*3600),
	}

	for name, zone := range zones {
		t.Run(name, func(t *testing.T) {
			orig := time.Local
			time.Local = zone
			t.Cleanup(func() { time.Local = orig })

			db := newMigratedDB(t)
			mustExec(t, db, `INSERT INTO users (id, username, password, role_id) VALUES (1, 'tokuser', 'x', 3)`)
			repo, err := NewUserRepository(db)
			if err != nil {
				t.Fatalf("NewUserRepository: %v", err)
			}

			now := time.Now()
			if err := repo.CreateRefreshToken("expired", 1, now.Add(-time.Hour)); err != nil {
				t.Fatalf("create expired: %v", err)
			}
			if err := repo.CreateRefreshToken("valid", 1, now.Add(time.Hour)); err != nil {
				t.Fatalf("create valid: %v", err)
			}

			if _, err := repo.RotateRefreshToken("expired", "expired-next", now.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
				t.Errorf("expired token must not be accepted, got %v", err)
			}
			if _, err := repo.RotateRefreshToken("valid", "valid-next", now.Add(time.Hour)); err != nil {
				t.Errorf("valid token must be accepted, got %v", err)
			}

			if n := tokenRows(t, db, "expired"); n != 1 {
				t.Fatalf("the expired token should still be in the table before cleanup, found %d", n)
			}
			if err := repo.CleanupExpiredRefreshTokens(); err != nil {
				t.Fatalf("cleanup: %v", err)
			}
			if n := tokenRows(t, db, "expired"); n != 0 {
				t.Error("cleanup must delete the expired token")
			}
			if n := tokenRows(t, db, "valid"); n != 1 {
				t.Error("cleanup must keep the token that is still valid (marked used, kept for reuse detection)")
			}
			if n := tokenRows(t, db, "valid-next"); n != 1 {
				t.Error("cleanup must keep the successor token")
			}
		})
	}
}

func TestRefreshTokenIsStoredHashedAndRotatable(t *testing.T) {
	db := newMigratedDB(t)
	mustExec(t, db, `INSERT INTO users (id, username, password, role_id) VALUES (1, 'tokuser', 'x', 3)`)
	repo, err := NewUserRepository(db)
	if err != nil {
		t.Fatalf("NewUserRepository: %v", err)
	}

	const tok, next = "plain-refresh-token", "plain-refresh-token-2"
	if err := repo.CreateRefreshToken(tok, 1, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create: %v", err)
	}

	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ?`, tok); n != 0 {
		t.Error("the raw token must never be stored")
	}
	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ?`, hashRefreshToken(tok)); n != 1 {
		t.Error("the SHA-256 of the token must be stored")
	}

	if id, err := repo.RotateRefreshToken(tok, next, time.Now().Add(time.Hour)); err != nil || id != 1 {
		t.Fatalf("rotate by raw token: id=%d err=%v", id, err)
	}
	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ?`, next); n != 0 {
		t.Error("the raw successor token must never be stored")
	}
	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE token = ?`, hashRefreshToken(next)); n != 1 {
		t.Error("the SHA-256 of the successor token must be stored")
	}
	if _, err := repo.RotateRefreshToken(tok, "other", time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a just-used token must not rotate again, got %v", err)
	}
}

func TestRefreshTokenOfDisabledAccountIsRejected(t *testing.T) {
	db := newMigratedDB(t)
	mustExec(t, db, `INSERT INTO users (id, username, password, role_id, is_active) VALUES (1, 'off', 'x', 3, 0)`)
	repo, err := NewUserRepository(db)
	if err != nil {
		t.Fatalf("NewUserRepository: %v", err)
	}
	if err := repo.CreateRefreshToken("tok", 1, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := repo.RotateRefreshToken("tok", "tok2", time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a disabled account must not rotate, got %v", err)
	}
	if n := mustCount(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE used_at IS NOT NULL`); n != 0 {
		t.Error("a rejected rotation must leave the token unused")
	}
}
