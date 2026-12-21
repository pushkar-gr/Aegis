package handler

import (
	"Aegis/controller/internal/models"
	oidcPkg "Aegis/controller/internal/oidc"
	"Aegis/controller/internal/repository"
	"Aegis/controller/internal/service"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"
)

// OIDCHandler handles OIDC authentication endpoints.
type OIDCHandler struct {
	oidcManager *oidcPkg.OIDCManager
	authSvc     service.AuthService
	userRepo    repository.UserRepository
	roleRepo    repository.RoleRepository
	stateKey    []byte
}

// NewOIDCHandler creates a new OIDCHandler.
func NewOIDCHandler(oidcManager *oidcPkg.OIDCManager, authSvc service.AuthService, userRepo repository.UserRepository, roleRepo repository.RoleRepository) *OIDCHandler {
	h := &OIDCHandler{
		oidcManager: oidcManager,
		authSvc:     authSvc,
		userRepo:    userRepo,
		roleRepo:    roleRepo,
	}
	if authSvc != nil {
		h.stateKey = authSvc.DeriveKey("oidc-flow")
	}
	return h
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

	sealed, err := sealOIDCFlow(h.stateKey, oidcFlow{
		State: state, Provider: providerName, Verifier: verifier, Nonce: nonce,
		Expires: time.Now().Add(oidcStateTTL).Unix(),
	})
	if err != nil {
		log.Printf("[oidc] failed to seal login state: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
		return
	}
	setOIDCStateCookie(c.Writer, sealed)

	authURL := provider.Config.AuthCodeURL(state, opts...)
	c.Redirect(http.StatusTemporaryRedirect, authURL)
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

	sealed, cookieErr := c.Cookie(oidcStateCookie)
	var flow oidcFlow
	if cookieErr == nil {
		flow, cookieErr = openOIDCFlow(h.stateKey, sealed, time.Now())
	}
	if cookieErr != nil || subtle.ConstantTimeCompare([]byte(flow.State), []byte(state)) != 1 {
		log.Printf("[oidc] callback rejected: state does not match a login started by this browser")
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid or expired state"})
		return
	}
	clearOIDCStateCookie(c.Writer)
	entry := flow

	code := c.Query("code")
	if code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Code parameter missing"})
		return
	}

	provider, err := h.oidcManager.GetProvider(entry.Provider)
	if err != nil {
		log.Printf("[oidc] callback failed: provider '%s' from state no longer configured", entry.Provider)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid provider"})
		return
	}
	providerName := entry.Provider

	userInfo, err := h.exchangeCodeForUserInfo(c.Request.Context(), provider, code, entry.Verifier, entry.Nonce)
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

	if roleName == "root" {
		log.Printf("[oidc] login denied for user '%s' via %s: the role mapping resolves to root, which SSO may not assign", userInfo.Email, providerName)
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

	session, err := h.authSvc.IssueSession(user.Id, user.Username, providerName)
	if err != nil {
		log.Printf("[oidc] failed to issue session for user '%s': %v", user.Username, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
		return
	}

	setAccessCookie(c.Writer, session.TokenString, session.ExpiresAt)
	setRefreshCookie(c.Writer, session.RefreshToken, session.RefreshExpiry)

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
		if err := h.syncRole(user, roleName); err != nil {
			return nil, err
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

// syncRole applies the identity provider's current role mapping to an existing SSO user.
func (h *OIDCHandler) syncRole(user *models.User, roleName string) error {
	currentRole, _, err := h.userRepo.GetRoleAndIDByUsername(user.Username)
	if err != nil {
		return fmt.Errorf("failed to read current role: %w", err)
	}
	if currentRole == "root" || currentRole == roleName {
		return nil
	}

	roleID, err := h.roleRepo.GetIDByName(roleName)
	if err != nil {
		return fmt.Errorf("failed to get role ID for role '%s': %w", roleName, err)
	}
	if _, err := h.userRepo.UpdateRole(user.Id, roleID); err != nil {
		return fmt.Errorf("failed to update role: %w", err)
	}
	if err := h.userRepo.DeleteUserRefreshTokens(user.Id); err != nil {
		return fmt.Errorf("role updated but sessions could not be revoked: %w", err)
	}
	log.Printf("[oidc] role of user '%s' changed from '%s' to '%s' to follow the identity provider", user.Username, currentRole, roleName)
	user.RoleId = roleID
	return nil
}

// generateState creates a cryptographically random, URL-safe state token for CSRF protection.
func (h *OIDCHandler) generateState() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}
