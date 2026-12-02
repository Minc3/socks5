# syntax=docker/dockerfile:1

ARG GO_VERSION=1.24

# ---- Build stage ----
FROM golang:${GO_VERSION}-alpine AS build

WORKDIR /src

# Download modules first for better layer caching (there are no third-party deps today,
# but this keeps the cache valid if some are added later).
COPY go.mod go.sum* ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/socks5server ./example

# ---- Runtime stage ----
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/socks5server /usr/local/bin/socks5server

# Listen on all interfaces inside the container. Set SOCKS5_USER/SOCKS5_PASSWORD
# (or PROXY_USER/PROXY_PASS) to require authentication (strongly recommended when
# the port is exposed). The PROXY_* names match the cooolin/socks5 image, so it
# can be used as a drop-in replacement. SOCKS5_ADDR, if set, overrides PROXY_HOST/PROXY_PORT.
# For UDP ASSOCIATE through Docker port mapping, set SOCKS5_BIND_PORT to a fixed
# port, publish it as UDP, and set SOCKS5_BIND_IP to an address clients can reach.
ENV PROXY_HOST=0.0.0.0 \
    PROXY_PORT=1080 \
    SOCKS5_BIND_IP=0.0.0.0

EXPOSE 1080/tcp

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/socks5server"]
