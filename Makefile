.PHONY: up status test lint help

DOCKER_CONTEXT ?= desktop-linux
COMPOSE = docker --context $(DOCKER_CONTEXT) compose

help:
	@echo "Log Analysis & Anomaly Detection System"
	@echo "make up      — Build and start the Compose application"
	@echo "make status  — Show Compose service status"
	@echo "make test    — Run Go tests, Python tests, and React build"
	@echo "make lint    — Run Go fmt/vet, Python ruff, React lint"

up:
	$(COMPOSE) up -d --build

status:
	$(COMPOSE) ps

test:
	cd ingestion-service && go test -v -race -cover ./...
	cd processing-service && python3 -m pytest test_processor.py -v
	cd dashboard && npm ci && npm run build

lint:
	cd ingestion-service && gofmt -l . && go vet ./...
	cd processing-service && ruff check .
	cd dashboard && npm run lint
