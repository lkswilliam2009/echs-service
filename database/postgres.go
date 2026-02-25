package database

import (
	"context"
	"fmt"
	"jwt-auth-backend/config"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type DB struct {
	Pool *pgxpool.Pool
}

func New(cfg *config.DatabaseConfig) (*DB, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	poolConfig, err := pgxpool.ParseConfig(cfg.DSN())
	if err != nil {
		return nil, fmt.Errorf("unable to parse database config: %w", err)
	}

	poolConfig.MaxConns = int32(cfg.MaxOpenConns)
	poolConfig.MinConns = int32(cfg.MaxIdleConns)
	poolConfig.MaxConnLifetime = cfg.ConnMaxLifetime

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("unable to create connection pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("unable to ping database: %w", err)
	}

	return &DB{Pool: pool}, nil
}

func (db *DB) Close() {
	db.Pool.Close()
}

func (db *DB) SetUserContext(ctx context.Context, userID string, isAdmin bool) context.Context {
	// Set PostgreSQL RLS context variables
	conn, err := db.Pool.Acquire(ctx)
	if err != nil {
		return ctx
	}
	defer conn.Release()

	// Set app.current_user_id for RLS policies
	_, _ = conn.Exec(ctx, "SET LOCAL app.current_user_id = $1", userID)
	_, _ = conn.Exec(ctx, "SET LOCAL app.is_admin = $2", isAdmin)

	return ctx
}