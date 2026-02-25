package models

import (
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID                     uuid.UUID  `json:"id" db:"id"`
	Email                  string     `json:"email" db:"email"`
	PasswordHash           string     `json:"-" db:"password_hash"`
	Username               string     `json:"username" db:"username"`
	FullName               *string    `json:"full_name,omitempty" db:"full_name"`
	IsActive               bool       `json:"is_active" db:"is_active"`
	IsVerified             bool       `json:"is_verified" db:"is_verified"`
	FailedLoginAttempts    int        `json:"-" db:"failed_login_attempts"`
	LockedUntil            *time.Time `json:"-" db:"locked_until"`
	LastLoginAt            *time.Time `json:"last_login_at,omitempty" db:"last_login_at"`
	PasswordChangedAt      time.Time  `json:"-" db:"password_changed_at"`
	RefreshTokenHash       *string    `json:"-" db:"refresh_token_hash"`
	RefreshTokenExpiresAt  *time.Time `json:"-" db:"refresh_token_expires_at"`
	CreatedAt              time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at" db:"updated_at"`
}

type RegisterRequest struct {
	Email    string `json:"email" validate:"required,email,max=255"`
	Username string `json:"username" validate:"required,min=3,max=100,alphanum"`
	Password string `json:"password" validate:"required,min=12,max=128"`
	FullName string `json:"full_name,omitempty" validate:"omitempty,max=255"`
}

type LoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
}

type TokenResponse struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	ExpiresIn    int       `json:"expires_in"`
	User         UserInfo  `json:"user"`
}

type UserInfo struct {
	ID       uuid.UUID `json:"id"`
	Email    string    `json:"email"`
	Username string    `json:"username"`
	FullName *string   `json:"full_name,omitempty"`
}

type RefreshTokenRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type ChangePasswordRequest struct {
	OldPassword string `json:"old_password" validate:"required"`
	NewPassword string `json:"new_password" validate:"required,min=12,max=128"`
}

type SecurityEvent struct {
	ID        uuid.UUID       `json:"id" db:"id"`
	UserID    *uuid.UUID      `json:"user_id,omitempty" db:"user_id"`
	EventType string          `json:"event_type" db:"event_type"`
	IPAddress string          `json:"ip_address,omitempty" db:"ip_address"`
	UserAgent string          `json:"user_agent,omitempty" db:"user_agent"`
	Metadata  map[string]any  `json:"metadata,omitempty" db:"metadata"`
	Severity  string          `json:"severity" db:"severity"`
	CreatedAt time.Time       `json:"created_at" db:"created_at"`
}