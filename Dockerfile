FROM golang:1.25.0 AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /app/fleet-management ./cmd/server/main.go && \
    mkdir -p /opt/fleet-management && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /opt/fleet-management/fleet-agent-linux-amd64 ./cmd/agent/main.go && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o /opt/fleet-management/fleet-agent-linux-arm64 ./cmd/agent/main.go

FROM alpine:latest
RUN apk --no-cache add ca-certificates tzdata
WORKDIR /root/
COPY --from=builder /app/fleet-management .
COPY --from=builder /opt/fleet-management /opt/fleet-management
CMD ["./fleet-management"]