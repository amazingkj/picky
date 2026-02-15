FROM golang:1.22-alpine AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o picky ./cmd/picky

FROM alpine:3.19
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /build/picky /app/picky
COPY config.yaml /app/config.yaml
WORKDIR /app
ENTRYPOINT ["/app/picky"]
