FROM golang:1.25-alpine AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o picky ./cmd/picky

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /build/picky /app/picky
COPY config.example.yaml /app/config.yaml
WORKDIR /app
ENTRYPOINT ["/app/picky"]

# docker build --no-cache --platform linux/amd64 -t jiin724/picky:latest /Users/jiin/picky 2>&1
# docker push jiin724/picky:latest