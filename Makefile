.PHONY: build run dev test clean migrate swagger

# Build application
build:
	go build -o bin/api ./cmd/api

# Run application
run:
	go run ./cmd/api

# Development with Air (hot reload)
dev:
	air

# Run tests
test:
	go test -v ./...

# Clean build artifacts
clean:
	rm -rf bin/ tmp/

# Database migrations
migrate:
	psql $(DATABASE_URL) -f migrations/001_init.sql

# Generate swagger docs
swagger:
	swag init -g cmd/api/main.go

# Install dependencies
deps:
	go mod download
	go mod tidy

# Install Air
install-air:
	go install github.com/cosmtrek/air@latest

# Docker compose up
docker-up:
	docker-compose up -d

# Docker compose down
docker-down:
	docker-compose down

# Format code
fmt:
	go fmt ./...

# Lint
lint:
	golangci-lint run

# Run all checks
check: fmt lint test