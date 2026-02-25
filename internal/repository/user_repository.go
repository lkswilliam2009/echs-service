package repository

import (
	"context"
	"database/sql"
	"jwt-auth-backend/database"
	"jwt-auth-backend/internal/models"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type UserRepository struct {
	db *database.DB
}

func NewUserRepository(db *database.DB) *UserRepository {
	return &UserRepository{db: db}
}

func (r *UserRepository) Create(ctx context.Context, user *models.User) error {
	query := `
		INSERT INTO users (email, password_hash, username, full_name, is_active, is_verified)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, created_at, updated_at
	`

	return r.db.Pool.QueryRow(ctx, query,
		user.Email,
		user.PasswordHash,
		user.Username,
		user.FullName,
		user.IsActive,
		user.IsVerified,
	).Scan(&user.ID, &user.CreatedAt, &user.UpdatedAt)
}

func (r *UserRepository) GetByID(ctx context.Context, id uuid.UUID) (*models.User, error) {
	query := `
		SELECT id, email, password_hash, username, full_name, is_active, is_verified,
		       failed_login_attempts, locked_until, last_login_at, password_changed_at,
		       refresh_token_hash, refresh_token_expires_at, created_at, updated_at
		FROM users
		WHERE id = $1
	`

	user := &models.User{}
	err := r.db.Pool.QueryRow(ctx, query, id).Scan(
		&user.ID, &user.Email, &user.PasswordHash, &user.Username, &user.FullName,
		&user.IsActive, &user.IsVerified, &user.FailedLoginAttempts, &user.LockedUntil,
		&user.LastLoginAt, &user.PasswordChangedAt, &user.RefreshTokenHash,
		&user.RefreshTokenExpiresAt, &user.CreatedAt, &user.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}
	return user, nil
}

func (r *UserRepository) GetByEmail(ctx context.Context, email string) (*models.User, error) {
	query := `
		SELECT id, email, password_hash, username, full_name, is_active, is_verified,
		       failed_login_attempts, locked_until, last_login_at, password_changed_at,
		       refresh_token_hash, refresh_token_expires_at, created_at, updated_at
		FROM users
		WHERE email = $1
	`

	user := &models.User{}
	err := r.db.Pool.QueryRow(ctx, query, email).Scan(
		&user.ID, &user.Email, &user.PasswordHash, &user.Username, &user.FullName,
		&user.IsActive, &user.IsVerified, &user.FailedLoginAttempts, &user.LockedUntil,
		&user.LastLoginAt, &user.PasswordChangedAt, &user.RefreshTokenHash,
		&user.RefreshTokenExpiresAt, &user.CreatedAt, &user.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}
	return user, nil
}

func (r *UserRepository) GetByUsername(ctx context.Context, username string) (*models.User, error) {
	query := `
		SELECT id, email, password_hash, username, full_name, is_active, is_verified,
		       failed_login_attempts, locked_until, last_login_at, password_changed_at,
		       refresh_token_hash, refresh_token_expires_at, created_at, updated_at
		FROM users
		WHERE username = $1
	`

	user := &models.User{}
	err := r.db.Pool.QueryRow(ctx, query, username).Scan(
		&user.ID, &user.Email, &user.PasswordHash, &user.Username, &user.FullName,
		&user.IsActive, &user.IsVerified, &user.FailedLoginAttempts, &user.LockedUntil,
		&user.LastLoginAt, &user.PasswordChangedAt, &user.RefreshTokenHash,
		&user.RefreshTokenExpiresAt, &user.CreatedAt, &user.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}
	return user, nil
}

func (r *UserRepository) GetByRefreshTokenHash(ctx context.Context, hash string) (*models.User, error) {
	query := `
		SELECT id, email, password_hash, username, full_name, is_active, is_verified,
		       failed_login_attempts, locked_until, last_login_at, password_changed_at,
		       refresh_token_hash, refresh_token_expires_at, created_at, updated_at
		FROM users
		WHERE refresh_token_hash = $1
	`

	user := &models.User{}
	err := r.db.Pool.QueryRow(ctx, query, hash).Scan(
		&user.ID, &user.Email, &user.PasswordHash, &user.Username, &user.FullName,
		&user.IsActive, &user.IsVerified, &user.FailedLoginAttempts, &user.LockedUntil,
		&user.LastLoginAt, &user.PasswordChangedAt, &user.RefreshTokenHash,
		&user.RefreshTokenExpiresAt, &user.CreatedAt, &user.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}
	return user, nil
}

func (r *UserRepository) SaveRefreshToken(ctx context.Context, userID uuid.UUID, hash string, expiresAt time.Time) error {
	query := `
		UPDATE users 
		SET refresh_token_hash = $2, refresh_token_expires_at = $3
		WHERE id = $1
	`
	_, err := r.db.Pool.Exec(ctx, query, userID, hash, expiresAt)
	return err
}

func (r *UserRepository) ClearRefreshToken(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users 
		SET refresh_token_hash = NULL, refresh_token_expires_at = NULL
		WHERE id = $1
	`
	_, err := r.db.Pool.Exec(ctx, query, userID)
	return err
}

func (r *UserRepository) IncrementFailedLogin(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users 
		SET failed_login_attempts = failed_login_attempts + 1
		WHERE id = $1
	`
	_, err := r.db.Pool.Exec(ctx, query, userID)
	return err
}

func (r *UserRepository) ResetFailedLogin(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users 
		SET failed_login_attempts = 0, locked_until = NULL, last_login_at = $2
		WHERE id = $1
	`
	_, err := r.db.Pool.Exec(ctx, query, userID, time.Now())
	return err
}

func (r *UserRepository) LockAccount(ctx context.Context, userID uuid.UUID, until time.Time) error {
	query := `
		UPDATE users 
		SET locked_until = $2
		WHERE id = $1
	`
	_, err := r.db.Pool.Exec(ctx, query, userID, until)
	return err
}

func (r *UserRepository) UpdatePassword(ctx context.Context, userID uuid.UUID, newHash string) error {
	query := `
		UPDATE users 
		SET password_hash = $2, password_changed_at = $3
		WHERE id = $1
	`
	_, err := r.db.Pool.Exec(ctx, query, userID, newHash, time.Now())
	return err
}

func (r *UserRepository) LogSecurityEvent(ctx context.Context, userID *uuid.UUID, eventType string, ip net.IP, userAgent string, metadata map[string]any, severity string) error {
	query := `
		INSERT INTO security_events (user_id, event_type, ip_address, user_agent, metadata, severity)
		VALUES ($1, $2, $3, $4, $5, $6)
	`

	var ipAddr interface{}
	if ip != nil {
		ipAddr = ip.String()
	} else {
		ipAddr = nil
	}

	_, err := r.db.Pool.Exec(ctx, query, userID, eventType, ipAddr, userAgent, metadata, severity)
	return err
}

func (r *UserRepository) GetSecurityEvents(ctx context.Context, userID uuid.UUID, limit int) ([]models.SecurityEvent, error) {
	query := `
		SELECT id, user_id, event_type, ip_address, user_agent, metadata, severity, created_at
		FROM security_events
		WHERE user_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`

	rows, err := r.db.Pool.Query(ctx, query, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []models.SecurityEvent
	for rows.Next() {
		var event models.SecurityEvent
		var ipStr *string
		err := rows.Scan(
			&event.ID, &event.UserID, &event.EventType, &ipStr, &event.UserAgent,
			&event.Metadata, &event.Severity, &event.CreatedAt,
		)
		if err != nil {
			return nil, err
		}
		if ipStr != nil {
			event.IPAddress = *ipStr
		}
		events = append(events, event)
	}

	return events, nil
}