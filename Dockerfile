# ==========================================
# Build
# ==========================================
FROM golang:1.26-alpine3.23 AS builder


RUN apk add build-base
WORKDIR /app
COPY . /app

RUN make verify
RUN make build

# ==========================================
# Release
# ==========================================
FROM alpine:latest

RUN apk add --no-cache ca-certificates
COPY --from=builder /app/bin/punch-bus /usr/local/bin/

ENTRYPOINT ["punch-bus"]
