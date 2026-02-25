package services

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"jwt-auth-backend/config"
	"jwt-auth-backend/internal/models"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type JWTService struct {
	config *config.JWTConfig
}

type TokenClaims struct {
	UserID   string `json:"sub"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Type     string `json:"type"`
	jwt.RegisteredClaims
}

type TokenPair struct {
	AccessToken   string
	RefreshToken  string
	AccessExpiry  time.Time
	RefreshExpiry time.Time
	RefreshHash   string
}

func NewJWTService(cfg *config.JWTConfig) *JWTService {
	return &JWTService{config: cfg}
}

func (s *JWTService) GenerateTokenPair(user *models.User) (*TokenPair, error) {
	now := time.Now()

	// Access Token
	accessClaims := TokenClaims{
		UserID:   user.ID.String(),
		Username: user.Username,
		Email:    user.Email,
		Type:     "access",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(s.config.AccessExpiry)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    s.config.Issuer,
			Audience:  []string{s.config.Audience},
			ID:        uuid.New().String(),
		},
	}

	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims)
	accessTokenString, err := accessToken.SignedString([]byte(s.config.AccessSecret))
	if err != nil {
		return nil, fmt.Errorf("failed to sign access token: %w", err)
	}

	// Refresh Token (random string)
	refreshToken := uuid.New().String() + uuid.New().String()
	refreshTokenHash := s.hashRefreshToken(refreshToken)

	return &TokenPair{
		AccessToken:   accessTokenString,
		RefreshToken:  refreshToken,
		AccessExpiry:  now.Add(s.config.AccessExpiry),
		RefreshExpiry: now.Add(s.config.RefreshExpiry),
		RefreshHash:   refreshTokenHash,
	}, nil
}

func (s *JWTService) hashRefreshToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func (s *JWTService) ValidateAccessToken(tokenString string) (*TokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(s.config.AccessSecret), nil
	})

	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	if claims, ok := token.Claims.(*TokenClaims); ok && token.Valid {
		if claims.Type != "access" {
			return nil, fmt.Errorf("invalid token type")
		}
		return claims, nil
	}

	return nil, fmt.Errorf("invalid token claims")
}

func (s *JWTService) ValidateRefreshToken(token string, storedHash string) bool {
	hash := s.hashRefreshToken(token)
	return hash == storedHash
}

func (s *JWTService) GetTokenExpiry() time.Duration {
	return s.config.AccessExpiry
}