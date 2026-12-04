# syntax=docker/dockerfile:1
FROM node:22-alpine AS frontend

WORKDIR /app
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

FROM golang:1.25-alpine AS api

WORKDIR /src
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/cmd/api ./cmd/api
COPY backend/internal ./internal
RUN CGO_ENABLED=0 go build -o /out/dashboard-api ./cmd/api

FROM alpine:3.21

RUN apk --no-cache add ca-certificates wget
WORKDIR /app
COPY --from=api /out/dashboard-api /app/dashboard-api
COPY --from=frontend /app/dist /app/dist

ENV DASHBOARD_DIST_DIR=/app/dist \
    GIN_MODE=release
USER 65532:65532
EXPOSE 3001
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://localhost:3001/api/health || exit 1
CMD ["/app/dashboard-api"]
