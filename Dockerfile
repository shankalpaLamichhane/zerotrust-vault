# Build stage
FROM golang:1.26-alpine AS builder

WORKDIR /app

RUN apk add --no-cache git ca-certificates

COPY go.mod ./
RUN go mod download || true

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /app/bin/zerotrust-vault cmd/server/main.go
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /app/bin/zerotrust-vault-cli cmd/cli/main.go

# Minimal runtime stage
FROM alpine:3.20

WORKDIR /app
RUN apk --no-cache add ca-certificates curl tzdata

COPY --from=builder /app/bin/zerotrust-vault /app/zerotrust-vault
COPY --from=builder /app/bin/zerotrust-vault-cli /app/zerotrust-vault-cli

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD curl -f http://localhost:8080/api/status || exit 1

ENTRYPOINT ["/app/zerotrust-vault"]
CMD ["--port=8080"]
