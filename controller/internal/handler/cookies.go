package handler

import (
	"net/http"
	"time"
)

const (
	refreshCookiePath       = "/api/auth"
	legacyRefreshCookiePath = "/api/auth/refresh"
)

func setAccessCookie(w http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    value,
		Expires:  expires,
		HttpOnly: true,
		Secure:   true,
		Path:     "/",
		SameSite: http.SameSiteStrictMode,
	})
}

func setRefreshCookie(w http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    value,
		Expires:  expires,
		HttpOnly: true,
		Secure:   true,
		Path:     refreshCookiePath,
		SameSite: http.SameSiteStrictMode,
	})
	expireLegacyRefreshCookie(w)
}

func expireLegacyRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    "",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		Path:     legacyRefreshCookiePath,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearAuthCookies(w http.ResponseWriter) {
	setAccessCookie(w, "", time.Unix(0, 0))
	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    "",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		Path:     refreshCookiePath,
		SameSite: http.SameSiteStrictMode,
	})
	expireLegacyRefreshCookie(w)
}
