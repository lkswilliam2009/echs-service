package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"jwt-auth-backend/config"
	"jwt-auth-backend/internal/models"
	"jwt-auth-backend/internal/repository"
	"jwt-auth-backend/pkg/logger"
	"net"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUserNotFound       = errors.New("user not found")
	ErrUserLocked         = errors.New("account is locked")
	ErrUserInactive       = errors.New("account is inactive")
	ErrTokenInvalid       = errors.New("invalid or expired token")
	ErrEmailExists        = errors.New("email already exists")
	ErrUsernameExists     = errors.New("username already exists")
)

type AuthService struct {
	userRepo        *repository.UserRepository
	jwtService      *JWTService
	passwordService *PasswordService
	config          *config.SecurityConfig
}

func NewAuthService(
	userRepo *repository.UserRepository,
	jwtService *JWTService,
	passwordService *PasswordService,
	cfg *config.SecurityConfig,
) *AuthService {
	return &AuthService{
		userRepo:        userRepo,
		jwtService:      jwtService,
		passwordService: passwordService,
		config:          cfg,
	}
}

func (s *AuthService) Register(ctx context.Context, req *models.RegisterRequest) (*models.TokenResponse, error) {
	// Check if email exists
	existingUser, _ := s.userRepo.GetByEmail(ctx, req.Email)
	if existingUser != nil {
		return nil, ErrEmailExists
	}

	// Check if username exists
	existingUser, _ = s.userRepo.GetByUsername(ctx, req.Username)
	if existingUser != nil {
		return nil, ErrUsernameExists
	}

	// Hash password
	passwordHash, err := s.passwordService.Hash(req.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Create user
	user := &models.User{
		Email:        req.Email,
		Username:     req.Username,
		PasswordHash: passwordHash,
		IsActive:     true,
		IsVerified:   false,
	}

	if req.FullName != "" {
		user.FullName = &req.FullName
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// Generate tokens
	tokenPair, err := s.jwtService.GenerateTokenPair(user)
	if err != nil {
		return nil, err
	}

	// Save refresh token
	if err := s.userRepo.SaveRefreshToken(ctx, user.ID, tokenPair.RefreshHash, tokenPair.RefreshExpiry); err != nil {
		return nil, err
	}

	// Log security event
	s.logSecurityEvent(ctx, user.ID, "user_registered", "info", nil)

	return &models.TokenResponse{
		AccessToken:  tokenPair.AccessToken,
		RefreshToken: tokenPair.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int(s.jwtService.GetTokenExpiry().Seconds()),
		User: models.UserInfo{
			ID:       user.ID,
			Email:    user.Email,
			Username: user.Username,
			FullName: user.FullName,
		},
	}, nil
}

func (s *AuthService) Login(ctx context.Context, req *models.LoginRequest, c *fiber.Ctx) (*models.TokenResponse, error) {
	user, err := s.userRepo.GetByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.logSecurityEvent(ctx, nil, "login_failed_user_not_found", "warning", map[string]any{
				"email": req.Email,
			})
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	// Check if account is locked
	if user.LockedUntil != nil && time.Now().Before(*user.LockedUntil) {
		s.logSecurityEvent(ctx, &user.ID, "login_failed_account_locked", "warning", nil)
		return nil, ErrUserLocked
	}

	// Check if account is active
	if !user.IsActive {
		return nil, ErrUserInactive
	}

	// Verify password
	if err := s.passwordService.Verify(req.Password, user.PasswordHash); err != nil {
		// Increment failed attempts
		if err := s.userRepo.IncrementFailedLogin(ctx, user.ID); err != nil {
			logger.Error.Printf("Failed to increment failed login: %v", err)
		}

		// Lock account if max attempts reached
		if user.FailedLoginAttempts+1 >= s.config.MaxLoginAttempts {
			lockUntil := time.Now().Add(time.Duration(s.config.LockoutDurationMins) * time.Minute)
			if err := s.userRepo.LockAccount(ctx, user.ID, lockUntil); err != nil {
				logger.Error.Printf("Failed to lock account: %v", err)
			}
		}

		s.logSecurityEvent(ctx, &user.ID, "login_failed_invalid_password", "warning", map[string]any{
			"attempts": user.FailedLoginAttempts + 1,
		})
		return nil, ErrInvalidCredentials
	}

	// Reset failed attempts and update last login
	if err := s.userRepo.ResetFailedLogin(ctx, user.ID); err != nil {
		logger.Error.Printf("Failed to reset failed login: %v", err)
	}

	// Generate tokens
	tokenPair, err := s.jwtService.GenerateTokenPair(user)
	if err != nil {
		return nil, err
	}

	// Save refresh token (with rotation)
	if err := s.userRepo.SaveRefreshToken(ctx, user.ID, tokenPair.RefreshHash, tokenPair.RefreshExpiry); err != nil {
		return nil, err
	}

	s.logSecurityEvent(ctx, &user.ID, "login_success", "info", nil)

	return &models.TokenResponse{
		AccessToken:  tokenPair.AccessToken,
		RefreshToken: tokenPair.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int(s.jwtService.GetTokenExpiry().Seconds()),
		User: models.UserInfo{
			ID:       user.ID,
			Email:    user.Email,
			Username: user.Username,
			FullName: user.FullName,
		},
	}, nil
}

func (s *AuthService) RefreshToken(ctx context.Context, refreshToken string) (*models.TokenResponse, error) {
	// Hash the provided refresh token
	refreshHash := s.jwtService.hashRefreshToken(refreshToken)

	// Find user by refresh token hash
	user, err := s.userRepo.GetByRefreshTokenHash(ctx, refreshHash)
	if err != nil {
		return nil, ErrTokenInvalid
	}

	// Check if refresh token is expired
	if user.RefreshTokenExpiresAt == nil || time.Now().After(*user.RefreshTokenExpiresAt) {
		return nil, ErrTokenInvalid
	}

	// Generate new token pair (rotation)
	tokenPair, err := s.jwtService.GenerateTokenPair(user)
	if err != nil {
		return nil, err
	}

	// Save new refresh token (old one is automatically replaced)
	if err := s.userRepo.SaveRefreshToken(ctx, user.ID, tokenPair.RefreshHash, tokenPair.RefreshExpiry); err != nil {
		return nil, err
	}

	s.logSecurityEvent(ctx, &user.ID, "token_refreshed", "info", nil)

	return &models.TokenResponse{
		AccessToken:  tokenPair.AccessToken,
		RefreshToken: tokenPair.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int(s.jwtService.GetTokenExpiry().Seconds()),
		User: models.UserInfo{
			ID:       user.ID,
			Email:    user.Email,
			Username: user.Username,
			FullName: user.FullName,
		},
	}, nil
}

func (s *AuthService) Logout(ctx context.Context, userID uuid.UUID) error {
	if err := s.userRepo.ClearRefreshToken(ctx, userID); err != nil {
		return err
	}
	s.logSecurityEvent(ctx, &userID, "logout", "info", nil)
	return nil
}

func (s *AuthService) ChangePassword(ctx context.Context, userID uuid.UUID, oldPassword, newPassword string) error {
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return ErrUserNotFound
	}

	// Verify old password
	if err := s.passwordService.Verify(oldPassword, user.PasswordHash); err != nil {
		s.logSecurityEvent(ctx, &userID, "password_change_failed", "warning", nil)
		return ErrInvalidCredentials
	}

	// Hash new password
	newHash, err := s.passwordService.Hash(newPassword)
	if err != nil {
		return err
	}

	// Update password
	if err := s.userRepo.UpdatePassword(ctx, userID, newHash); err != nil {
		return err
	}

	// Clear all refresh tokens (force re-login)
	if err := s.userRepo.ClearRefreshToken(ctx, userID); err != nil {
		logger.Error.Printf("Failed to clear refresh tokens: %v", err)
	}

	s.logSecurityEvent(ctx, &userID, "password_changed", "info", nil)
	return nil
}

func (s *AuthService) logSecurityEvent(ctx context.Context, userID *uuid.UUID, eventType, severity string, metadata map[string]any) {
	// Get IP and user agent from context if available
	var ip, userAgent string
	if c, ok := ctx.Value("fiber_ctx").(*fiber.Ctx); ok {
		ip = c.IP()
		userAgent = c.Get("User-Agent")
	}

	// Parse IP
	var ipAddr net.IP
	if ip != "" {
		ipAddr = net.ParseIP(ip)
	}

	if err := s.userRepo.LogSecurityEvent(ctx, userID, eventType, ipAddr, userAgent, metadata, severity); err != nil {
		logger.Error.Printf("Failed to log security event: %v", err)
	}
}