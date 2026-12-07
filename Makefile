# Web Security Testing Workbench — developer tasks.
SHELL := /bin/bash
include .env
export

TEST_DB ?= postgres://wsw:$(POSTGRES_PASSWORD)@localhost:$(POSTGRES_PORT)/wsw_test?sslmode=disable

.PHONY: help db api web demo test test-go test-integration test-web lint sqlc build docker-up docker-down

help:            ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

db:              ## Start PostgreSQL only
	docker compose up -d postgres

api:             ## Run the API locally (needs `make db`)
	go run ./cmd/api

web:             ## Run the Vite dev server (proxies /api to :8090)
	npm --prefix frontend run dev

demo:            ## Run the local demo target site on 127.0.0.1:9900
	go run ./scripts/demosite

sqlc:            ## Regenerate type-safe queries
	sqlc generate

test: test-go test-web ## Run all tests

test-go:         ## Go unit tests (race detector)
	go test -race ./...

test-integration: ## Go tests incl. PostgreSQL integration tests
	docker compose exec -T postgres psql -U wsw -d wsw -tc "SELECT 1 FROM pg_database WHERE datname='wsw_test'" | grep -q 1 || \
	  docker compose exec -T postgres psql -U wsw -d wsw -c "CREATE DATABASE wsw_test"
	WSW_TEST_DATABASE_URL="$(TEST_DB)" go test -race -count=1 ./...

test-web:        ## Frontend tests
	npm --prefix frontend test

lint:            ## go vet + eslint + tsc
	go vet ./...
	npm --prefix frontend run lint
	npm --prefix frontend run typecheck

build:           ## Build API binary and frontend bundle
	go build -o bin/wsw-api ./cmd/api
	npm --prefix frontend run build

docker-up:       ## Build and start the full stack
	docker compose up -d --build

docker-down:     ## Stop the stack (data volume is kept)
	docker compose down
