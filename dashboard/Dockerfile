# syntax=docker/dockerfile:1
FROM node:22-alpine AS builder

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

# ----------------------------------------------------------
FROM node:22-alpine AS deps

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# ----------------------------------------------------------
FROM node:22-alpine

RUN apk --no-cache add wget
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY server.js ./
COPY database.js ./
COPY --from=builder /app/dist ./dist

ENV NODE_ENV=production \
    NODE_ORACLEDB_DRIVER_MODE=thin
EXPOSE 3001
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://localhost:3001/api/health || exit 1
CMD ["node", "server.js"]
