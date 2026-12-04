.PHONY: up status api frontend test lint help userctl migrate-up migrate-status migrate-validate migrate-version

DOCKER_CONTEXT ?=
COMPOSE = docker $(if $(DOCKER_CONTEXT),--context $(DOCKER_CONTEXT)) compose

help:
	@echo "Log Analysis & Anomaly Detection System"
	@echo "make up      — Build and start the Compose application"
	@echo "make status  — Show Compose service status"
	@echo "make api     — Run the Go dashboard API on port 3001"
	@echo "make userctl — Build backend/bin/userctl"
	@echo "make frontend — Run the Vite development server"
	@echo "make test    — Run Go, Python, and React tests and build React"
	@echo "make lint    — Run Go fmt/vet, Python ruff, React lint"
	@echo "make migrate-{up,status,validate,version} — Run the Oracle migration CLI"

up:
	$(COMPOSE) up -d --build

status:
	$(COMPOSE) ps

api:
	cd backend && go run ./cmd/api

userctl:
	mkdir -p backend/bin
	cd backend && go build -o bin/userctl ./cmd/userctl

frontend:
	cd dashboard && npm run dev

test:
	cd backend && go test -v -race -cover ./...
	cd processing-service && python3 -m pytest test_processor.py -v
	cd dashboard && npm ci && npm test && npm run build

lint:
	cd backend && gofmt -l . && go vet ./...
	cd processing-service && ruff check .
	cd dashboard && npm run lint

migrate-up migrate-status migrate-validate migrate-version:
	$(COMPOSE) run --rm --build migrate $(@:migrate-%=%)
