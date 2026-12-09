package handler

import (
	"net/http"
	"time"
)

const (
	refreshCookiePath       = "/api/auth"
	legacyRefreshCookiePath = "/api/auth/refresh"
)

const (
	oidcStateCookie     = "oidc_state"
	oidcStateCookiePath = "/api/auth/oidc"
	oidcStateTTL        = 10 * time.Minute
)

func setOIDCStateCookie(w http.ResponseWriter, state string) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    state,
		MaxAge:   int(oidcStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   true,
		Path:     oidcStateCookiePath,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearOIDCStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    "",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		Path:     oidcStateCookiePath,
		SameSite: http.SameSiteLaxMode,
	})
}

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
