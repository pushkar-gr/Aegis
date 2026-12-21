package service

import (
	"Aegis/controller/internal/models"
	"Aegis/controller/internal/repository"
	"Aegis/controller/internal/utils"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// refreshTokenLifetime is how long a refresh token is valid.
const refreshTokenLifetime = 7 * 24 * time.Hour

// AuthConfig holds JWT signing configuration.
type AuthConfig struct {
	JwtAlgorithm  string
	JWTKey        []byte
	PrivateKey    *rsa.PrivateKey
	PublicKey     *rsa.PublicKey
	TokenLifetime time.Duration
}

// LoginResult is used for successful Login.
type LoginResult struct {
	TokenString   string
	RefreshToken  string
	ExpiresAt     time.Time
	RefreshExpiry time.Time
	RoleName      string
}

// CurrentUserInfo is returned by GetCurrentUser.
type CurrentUserInfo struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	RoleId   int    `json:"role_id"`
}

// TokenResult is used for RefreshToken.
type TokenResult struct {
	TokenString   string
	ExpiresAt     time.Time
	RoleName      string
	RefreshToken  string
	RefreshExpiry time.Time
}

// dummyHash is used to mitigate timing attack during login.
var dummyHash = mustDummyHash()

func mustDummyHash() string {
	h, err := utils.HashPassword("dummy-password-for-timing-safety")
	if err != nil {
		panic(fmt.Sprintf("failed to init dummy hash: %v", err))
	}
	return h
}

// AuthService handles authentication and token lifecycle.
type AuthService interface {
	Login(username, password string) (*LoginResult, error)
	Logout(refreshToken string) error
	UpdatePassword(username, oldPassword, newPassword string) error
	GetCurrentUser(username string) (*CurrentUserInfo, error)
	RefreshToken(token string) (*TokenResult, error)
	GenerateAccessToken(claims *models.Claims) (string, error)
	IssueSession(userID int, username, provider string) (*LoginResult, error)
	DeriveKey(purpose string) []byte
}

type authService struct {
	userRepo repository.UserRepository
	cfg      AuthConfig
}

// NewAuthService creates a new AuthService.
func NewAuthService(userRepo repository.UserRepository, cfg AuthConfig) AuthService {
	if cfg.JwtAlgorithm == "RS256" && cfg.PrivateKey == nil {
		panic("auth: RS256 configured without a private key")
	}
	return &authService{userRepo: userRepo, cfg: cfg}
}

func (s *authService) Login(username, password string) (*LoginResult, error) {
	storedHash, isActive, err := s.userRepo.GetCredentials(username)
	if errors.Is(err, repository.ErrNotFound) {
		utils.CheckPasswordHash(password, dummyHash)
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("database error: %w", err)
	}

	if storedHash == "" {
		utils.CheckPasswordHash(password, dummyHash)
		return nil, ErrInvalidCredentials
	}

	if !utils.CheckPasswordHash(password, storedHash) {
		return nil, ErrInvalidCredentials
	}

	if !isActive {
		return nil, ErrAccountDisabled
	}

	userID, err := s.userRepo.GetIDByUsername(username)
	if err != nil {
		return nil, fmt.Errorf("failed to get user ID: %w", err)
	}
	return s.IssueSession(userID, username, "local")
}

func (s *authService) IssueSession(userID int, username, provider string) (*LoginResult, error) {
	roleName, roleID, err := s.userRepo.GetRoleAndIDByUsername(username)
	if err != nil {
		return nil, fmt.Errorf("failed to get role for user %q: %w", username, err)
	}

	expiresAt := time.Now().Add(s.cfg.TokenLifetime)
	claims := &models.Claims{
		Username: username,
		Role:     roleName,
		RoleID:   roleID,
		Provider: provider,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			Issuer:    "aegis-controller",
			Subject:   username,
		},
	}

	tokenString, err := s.GenerateAccessToken(claims)
	if err != nil {
		return nil, fmt.Errorf("token generation error: %w", err)
	}

	refreshToken, err := utils.GenerateSecureToken(32)
	if err != nil {
		return nil, fmt.Errorf("refresh token generation error: %w", err)
	}

	refreshExpiry := time.Now().Add(refreshTokenLifetime)
	if err := s.userRepo.CreateRefreshToken(refreshToken, userID, refreshExpiry); err != nil {
		return nil, fmt.Errorf("failed to store refresh token: %w", err)
	}

	return &LoginResult{
		TokenString:   tokenString,
		RefreshToken:  refreshToken,
		ExpiresAt:     expiresAt,
		RefreshExpiry: refreshExpiry,
		RoleName:      roleName,
	}, nil
}

func (s *authService) DeriveKey(purpose string) []byte {
	secret := s.cfg.JWTKey
	if s.cfg.JwtAlgorithm == "RS256" {
		secret = x509.MarshalPKCS1PrivateKey(s.cfg.PrivateKey)
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("aegis/derive/" + purpose))
	return m.Sum(nil)
}

func (s *authService) Logout(refreshToken string) error {
	if err := s.userRepo.RevokeRefreshTokenFamily(refreshToken); err != nil {
		return fmt.Errorf("failed to revoke refresh token: %w", err)
	}
	return nil
}

func (s *authService) UpdatePassword(username, oldPassword, newPassword string) error {
	provider, err := s.userRepo.GetProvider(username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrInvalidCredentials
		}
		return fmt.Errorf("database error: %w", err)
	}

	if provider != "local" {
		return ErrSSOPasswordChange
	}

	storedHash, err := s.userRepo.GetPasswordHash(username)
	if err != nil {
		return fmt.Errorf("database error: %w", err)
	}

	if !utils.CheckPasswordHash(oldPassword, storedHash) {
		return ErrInvalidCredentials
	}

	if err := utils.ValidatePasswordComplexity(newPassword); err != nil {
		return err
	}

	newHash, err := utils.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hashing error: %w", err)
	}

	rows, err := s.userRepo.UpdatePassword(username, newHash)
	if err != nil {
		return fmt.Errorf("update error: %w", err)
	}
	if rows == 0 {
		return ErrUserNotFound
	}

	userID, err := s.userRepo.GetIDByUsername(username)
	if err != nil {
		return fmt.Errorf("password updated but sessions could not be revoked: %w", err)
	}
	if err := s.userRepo.DeleteUserRefreshTokens(userID); err != nil {
		return fmt.Errorf("password updated but sessions could not be revoked: %w", err)
	}
	return nil
}

func (s *authService) GetCurrentUser(username string) (*CurrentUserInfo, error) {
	roleName, roleID, err := s.userRepo.GetRoleAndIDByUsername(username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("database error: %w", err)
	}
	return &CurrentUserInfo{Username: username, Role: roleName, RoleId: roleID}, nil
}

func (s *authService) RefreshToken(token string) (*TokenResult, error) {
	newRefreshToken, err := utils.GenerateSecureToken(32)
	if err != nil {
		return nil, fmt.Errorf("refresh token generation error: %w", err)
	}

	refreshExpiry := time.Now().Add(refreshTokenLifetime)
	userID, err := s.userRepo.RotateRefreshToken(token, newRefreshToken, refreshExpiry)
	if err != nil {
		switch {
		case errors.Is(err, repository.ErrRefreshTokenReused):
			log.Printf("[auth] SECURITY: refresh token reuse detected for user id %d; token family revoked", userID)
			return nil, ErrInvalidRefreshToken
		case errors.Is(err, repository.ErrNotFound):
			return nil, ErrInvalidRefreshToken
		}
		return nil, fmt.Errorf("failed to rotate refresh token: %w", err)
	}

	username, roleName, provider, roleID, _, err := s.userRepo.GetFullInfoByID(userID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrInvalidRefreshToken
		}
		return nil, fmt.Errorf("failed to look up user: %w", err)
	}

	expiresAt := time.Now().Add(s.cfg.TokenLifetime)
	claims := &models.Claims{
		Username: username,
		Role:     roleName,
		RoleID:   roleID,
		Provider: provider,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			Issuer:    "aegis-controller",
			Subject:   username,
		},
	}

	tokenString, err := s.GenerateAccessToken(claims)
	if err != nil {
		return nil, fmt.Errorf("token generation error: %w", err)
	}

	return &TokenResult{
		TokenString:   tokenString,
		ExpiresAt:     expiresAt,
		RoleName:      roleName,
		RefreshToken:  newRefreshToken,
		RefreshExpiry: refreshExpiry,
	}, nil
}

func (s *authService) GenerateAccessToken(claims *models.Claims) (string, error) {
	switch s.cfg.JwtAlgorithm {
	case "RS256":
		return utils.GenerateTokenRS256(claims, s.cfg.PrivateKey)
	case "HS256":
		return utils.GenerateTokenHS256(claims, s.cfg.JWTKey)
	default:
		return "", fmt.Errorf("unsupported JWT algorithm %q", s.cfg.JwtAlgorithm)
	}
}
