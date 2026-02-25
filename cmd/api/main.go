package main

import (
	"context"
	"fmt"
	"jwt-auth-backend/config"
	"jwt-auth-backend/database"
	"jwt-auth-backend/internal/handlers"
	"jwt-auth-backend/internal/middleware"
	"jwt-auth-backend/internal/repository"
	"jwt-auth-backend/internal/services"
	"jwt-auth-backend/pkg/logger"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "jwt-auth-backend/docs"

	"github.com/gofiber/fiber/v2"
	fiberLogger "github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/swagger"
)

// @title JWT Auth API
// @version 1.0
// @description Secure JWT Authentication API with PostgreSQL
// @termsOfService http://swagger.io/terms/

// @contact.name API Support
// @contact.email support@example.com

// @license.name MIT
// @license.url https://opensource.org/licenses/MIT

// @host localhost:8080
// @BasePath /api/v1

// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description Type "Bearer" followed by a space and JWT token.

func main() {
	// Initialize logger
	logger.Init()

	// Load config
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Initialize database
	db, err := database.New(&cfg.Database)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()

	logger.Info.Println("Connected to database")

	// Initialize repositories
	userRepo := repository.NewUserRepository(db)

	// Initialize services
	passwordService := services.NewPasswordService(cfg.Security.BcryptCost)
	jwtService := services.NewJWTService(&cfg.JWT)
	authService := services.NewAuthService(userRepo, jwtService, passwordService, &cfg.Security)

	// Initialize handlers
	authHandler := handlers.NewAuthHandler(authService)

	// Setup Fiber app
	app := fiber.New(fiber.Config{
		AppName:      "JWT Auth API",
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			if e, ok := err.(*fiber.Error); ok {
				code = e.Code
			}
			return c.Status(code).JSON(fiber.Map{
				"error": err.Error(),
			})
		},
	})

	// Setup middleware
	middleware.SetupSecurityMiddleware(app)

	// Swagger documentation
	app.Get("/swagger/*", swagger.HandlerDefault)

	// Health check
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"status": "healthy",
			"time":   time.Now().Format(time.RFC3339),
		})
	})

	// API v1 routes
	v1 := app.Group("/api/v1")

	// Auth routes (public)
	auth := v1.Group("/auth")
	auth.Post("/register", middleware.StrictRateLimit(), authHandler.Register)
	auth.Post("/login", middleware.StrictRateLimit(), authHandler.Login)
	auth.Post("/refresh", authHandler.RefreshToken)

	// Protected routes
	protected := v1.Group("")
	protected.Use(middleware.AuthMiddleware(jwtService))

	// Auth routes (protected)
	protected.Post("/auth/logout", authHandler.Logout)
	protected.Put("/auth/change-password", authHandler.ChangePassword)

	// User routes
	protected.Get("/me", authHandler.GetProfile)

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		addr := fmt.Sprintf("%s:%s", cfg.Server.Host, cfg.Server.Port)
		logger.Info.Printf("Server starting on %s", addr)
		if err := app.Listen(addr); err != nil {
			log.Fatalf("Failed to start server: %v", err)
		}
	}()

	<-quit
	logger.Info.Println("Shutting down server...")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := app.ShutdownWithContext(ctx); err != nil {
		logger.Error.Printf("Server forced to shutdown: %v", err)
	}

	logger.Info.Println("Server exited")
}