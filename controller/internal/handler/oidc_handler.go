package handler

import (
	"Aegis/controller/internal/models"
	oidcPkg "Aegis/controller/internal/oidc"
	"Aegis/controller/internal/repository"
	"Aegis/controller/internal/service"
	"Aegis/controller/internal/utils"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

type stateEntry struct {
	provider string
	verifier string
	nonce    string
	expiry   time.Time
}

// OIDCHandler handles OIDC authentication endpoints.
type OIDCHandler struct {
	oidcManager *oidcPkg.OIDCManager
	authSvc     service.AuthService
	userRepo    repository.UserRepository
	roleRepo    repository.RoleRepository
	stateMu     sync.Mutex
	states      map[string]stateEntry
}

// NewOIDCHandler creates a new OIDCHandler.
func NewOIDCHandler(oidcManager *oidcPkg.OIDCManager, authSvc service.AuthService, userRepo repository.UserRepository, roleRepo repository.RoleRepository) *OIDCHandler {
	return &OIDCHandler{
		oidcManager: oidcManager,
		authSvc:     authSvc,
		userRepo:    userRepo,
		roleRepo:    roleRepo,
		states:      make(map[string]stateEntry),
	}
}

// ListProviders returns the list of enabled OIDC providers.
func (h *OIDCHandler) ListProviders(c *gin.Context) {
	if h.oidcManager == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "OIDC not enabled"})
		return
	}

	providers := make([]string, 0, len(h.oidcManager.Providers))
	for name := range h.oidcManager.Providers {
		providers = append(providers, name)
	}
	c.JSON(http.StatusOK, gin.H{"providers": providers})
}

// Login initiates the OIDC authentication flow for a provider.
func (h *OIDCHandler) Login(c *gin.Context) {
	if h.oidcManager == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "OIDC not enabled"})
		return
	}

	providerName := c.Query("provider")
	if providerName == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Provider parameter required"})
		return
	}

	provider, err := h.oidcManager.GetProvider(providerName)
	if err != nil {
		log.Printf("[oidc] provider not found: %s", providerName)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid provider"})
		return
	}

	state := h.generateState()

	verifier := oauth2.GenerateVerifier()
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}

	var nonce string
	if provider.Verifier != nil {
		nonce = h.generateState()
		opts = append(opts, gooidc.Nonce(nonce))
	}

	h.storeState(state, stateEntry{provider: providerName, verifier: verifier, nonce: nonce})
	setOIDCStateCookie(c.Writer, state)

	authURL := provider.Config.AuthCodeURL(state, opts...)
	c.Redirect(http.StatusTemporaryRedirect, authURL)
}

func (h *OIDCHandler) storeState(state string, entry stateEntry) {
	h.stateMu.Lock()
	defer h.stateMu.Unlock()

	entry.expiry = time.Now().Add(oidcStateTTL)
	h.states[state] = entry
	h.cleanExpiredStates()
}

func (h *OIDCHandler) consumeState(state string) (stateEntry, bool) {
	h.stateMu.Lock()
	defer h.stateMu.Unlock()

	entry, ok := h.states[state]
	if ok {
		delete(h.states, state)
	}
	return entry, ok
}

// Callback handles the OAuth2 callback after provider authentication.
func (h *OIDCHandler) Callback(c *gin.Context) {
	if h.oidcManager == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "OIDC not enabled"})
		return
	}

	state := c.Query("state")
	if state == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "State parameter missing"})
		return
	}

	cookieState, cookieErr := c.Cookie(oidcStateCookie)
	if cookieErr != nil || subtle.ConstantTimeCompare([]byte(cookieState), []byte(state)) != 1 {
		log.Printf("[oidc] callback rejected: state does not match the browser that started the login")
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid or expired state"})
		return
	}
	clearOIDCStateCookie(c.Writer)

	entry, ok := h.consumeState(state)
	if !ok || time.Now().After(entry.expiry) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid or expired state"})
		return
	}

	code := c.Query("code")
	if code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Code parameter missing"})
		return
	}

	provider, err := h.oidcManager.GetProvider(entry.provider)
	if err != nil {
		log.Printf("[oidc] callback failed: provider '%s' from state no longer configured", entry.provider)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid provider"})
		return
	}
	providerName := entry.provider

	userInfo, err := h.exchangeCodeForUserInfo(c.Request.Context(), provider, code, entry.verifier, entry.nonce)
	if err != nil {
		log.Printf("[oidc] failed to exchange code with %s: %v", providerName, err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication failed"})
		return
	}

	if userInfo.Email != "" && !userInfo.EmailVerified {
		log.Printf("[oidc] login denied for subject '%s' via %s: email not verified", userInfo.Subject, providerName)
		c.JSON(http.StatusForbidden, gin.H{"error": "Access denied: email not verified"})
		return
	}

	roleName := provider.MapClaimsToRole(userInfo.Email, userInfo.Groups)

	if roleName == "" || roleName == "none" {
		log.Printf("[oidc] login denied for user '%s' via %s: no role mapping and no default role", userInfo.Email, providerName)
		c.JSON(http.StatusForbidden, gin.H{"error": "Access denied: no role assigned"})
		return
	}

	user, err := h.getOrCreateOIDCUser(userInfo, providerName, roleName)
	if err != nil {
		log.Printf("[oidc] failed to get or create user: %v", err)
		if errors.Is(err, errAccountCollision) {
			c.JSON(http.StatusConflict, gin.H{"error": "An account already exists with this email under a different login method"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
		return
	}

	if !user.IsActive {
		log.Printf("[oidc] login failed for user '%s': account is inactive", user.Username)
		c.JSON(http.StatusForbidden, gin.H{"error": "Account is disabled"})
		return
	}

	expiresAt := time.Now().Add(time.Hour)
	claims := &models.Claims{
		Username: user.Username,
		Role:     roleName,
		RoleID:   user.RoleId,
		Provider: providerName,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			Issuer:    "aegis-controller",
			Subject:   user.Username,
		},
	}

	tokenString, err := h.authSvc.GenerateAccessToken(claims)
	if err != nil {
		log.Printf("[oidc] token generation error for user '%s': %v", user.Username, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
		return
	}

	setAccessCookie(c.Writer, tokenString, expiresAt)

	refreshToken, err := utils.GenerateSecureToken(32)
	if err != nil {
		log.Printf("[oidc] failed to generate refresh token: %v", err)
	} else {
		refreshExpiry := time.Now().Add(7 * 24 * time.Hour)
		if err := h.userRepo.CreateRefreshToken(refreshToken, user.Id, refreshExpiry); err != nil {
			log.Printf("[oidc] failed to store refresh token: %v", err)
		} else {
			setRefreshCookie(c.Writer, refreshToken, refreshExpiry)
		}
	}

	log.Printf("[oidc] login successful for user '%s' via %s", user.Username, providerName)
	c.Redirect(http.StatusTemporaryRedirect, "/static/pages/dashboard.html")
}

// oidcUserInfo contains user info extracted from an OIDC provider.
type oidcUserInfo struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
}

// exchangeCodeForUserInfo exchanges an OAuth2 authorization code for user information.
// It supports both standard OIDC providers (via ID token verification) and GitHub OAuth2.
func (h *OIDCHandler) exchangeCodeForUserInfo(ctx context.Context, provider *oidcPkg.Provider, code, verifier, nonce string) (*oidcUserInfo, error) {
	oauth2Token, err := provider.Config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("failed to exchange token: %w", err)
	}

	userInfo := &oidcUserInfo{}

	if provider.Verifier != nil {
		rawIDToken, ok := oauth2Token.Extra("id_token").(string)
		if !ok {
			return nil, fmt.Errorf("no id_token in token response")
		}
		idToken, err := provider.Verifier.Verify(ctx, rawIDToken)
		if err != nil {
			return nil, fmt.Errorf("failed to verify ID token: %w", err)
		}
		if nonce == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 {
			return nil, fmt.Errorf("ID token nonce does not match the login request")
		}
		var claims struct {
			Email         string `json:"email"`
			EmailVerified bool   `json:"email_verified"`
			Name          string `json:"name"`
		}
		if err := idToken.Claims(&claims); err != nil {
			return nil, fmt.Errorf("failed to parse claims: %w", err)
		}
		userInfo.Subject = idToken.Subject
		userInfo.Email = claims.Email
		userInfo.EmailVerified = claims.EmailVerified
		userInfo.Name = claims.Name
	} else {
		client := provider.Config.Client(ctx, oauth2Token)
		resp, err := client.Get("https://api.github.com/user")
		if err != nil {
			return nil, fmt.Errorf("failed to get user info: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		var githubUser struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
			Name  string `json:"name"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&githubUser); err != nil {
			return nil, fmt.Errorf("failed to decode user info: %w", err)
		}
		userInfo.Subject = fmt.Sprintf("%d", githubUser.ID)
		userInfo.Name = githubUser.Name

		emailResp, err := client.Get("https://api.github.com/user/emails")
		if err != nil {
			return nil, fmt.Errorf("failed to get user emails: %w", err)
		}
		defer func() { _ = emailResp.Body.Close() }()
		var emails []struct {
			Email    string `json:"email"`
			Primary  bool   `json:"primary"`
			Verified bool   `json:"verified"`
		}
		if err := json.NewDecoder(emailResp.Body).Decode(&emails); err != nil {
			return nil, fmt.Errorf("failed to decode user emails: %w", err)
		}
		for _, e := range emails {
			if e.Primary && e.Verified {
				userInfo.Email = e.Email
				userInfo.EmailVerified = true
				break
			}
		}
	}
	return userInfo, nil
}

var errAccountCollision = errors.New("account collision")

// getOrCreateOIDCUser looks up an existing OIDC user by provider and subject ID,
// updating their email if needed, or creates a new user with the mapped role on first login.
func (h *OIDCHandler) getOrCreateOIDCUser(userInfo *oidcUserInfo, provider, roleName string) (*models.User, error) {
	user, err := h.userRepo.GetByProviderAndID(provider, userInfo.Subject)
	if err == nil {
		if userInfo.Email != "" {
			if err := h.userRepo.UpdateEmail(user.Id, userInfo.Email); err != nil {
				log.Printf("[oidc] failed to update email for user %s: %v", user.Username, err)
			}
		}
		log.Printf("[oidc] found existing user '%s' from provider '%s'", user.Username, provider)
		return user, nil
	}
	if !errors.Is(err, repository.ErrNotFound) {
		return nil, fmt.Errorf("failed to look up user: %w", err)
	}

	roleID, err := h.roleRepo.GetIDByName(roleName)
	if err != nil {
		return nil, fmt.Errorf("failed to get role ID for role '%s': %w", roleName, err)
	}

	username := userInfo.Email
	if username == "" {
		username = fmt.Sprintf("%s_%s", provider, userInfo.Subject)
	}

	newUser, err := h.userRepo.CreateOIDCUser(username, provider, userInfo.Subject, userInfo.Email, roleID)
	if err != nil {
		if errors.Is(err, repository.ErrDuplicate) {
			// Either the same identity completed a first login concurrently,
			// or the username belongs to an account from another login method.
			if existing, lookupErr := h.userRepo.GetByProviderAndID(provider, userInfo.Subject); lookupErr == nil {
				return existing, nil
			}
			return nil, fmt.Errorf("%w: an account already exists for %q under a different login method", errAccountCollision, username)
		}
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	log.Printf("[oidc] created new user '%s' with role '%s' from provider '%s'", username, roleName, provider)
	return newUser, nil
}

// generateState creates a cryptographically random, URL-safe state token for CSRF protection.
func (h *OIDCHandler) generateState() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}

// cleanExpiredStates removes state tokens that have passed their expiry time.
// Must be called with h.stateMu held.
func (h *OIDCHandler) cleanExpiredStates() {
	now := time.Now()
	for state, entry := range h.states {
		if now.After(entry.expiry) {
			delete(h.states, state)
		}
	}
}
