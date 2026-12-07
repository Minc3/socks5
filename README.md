# socks5

Provides the `socks5` package implementing a zero-dependency Go [SOCKS5 server](https://datatracker.ietf.org/doc/html/rfc1928) (RFC 1928) with username/password authentication (RFC 1929) and authenticated UDP ASSOCIATE support.

## Features

* Zero third-party dependencies (Go standard library only)
* "No Auth" mode and RFC 1929 Username/Password authentication (constant-time credential verification, server-enforced method preference order)
* `CONNECT` command support with configurable handshake and dial timeouts
* Authenticated `UDP ASSOCIATE` command support bound to the TCP control connection lifetime, with source IP/port enforcement, per-target rule evaluation, and unsolicited packet filtering
* Granular `RuleSet` filtering including built-in `DenyPrivateIPs` SSRF protection
* Custom `NameResolver` and `AddressRewriter` hooks

## TODO

* Support for the `BIND` command

## Installation

```sh
go get github.com/Minc3/socks5
```

## Example

```go
package main

import (
	"log"

	"github.com/Minc3/socks5"
)

func main() {
	creds := socks5.StaticCredentials{
		"user": "password",
	}

	conf := &socks5.Config{
		Credentials: creds,
		// Block loopback, RFC 1918 private, link-local (cloud metadata), and special-use IPs.
		Rules: socks5.DenyPrivateIPs(socks5.PermitAll()),
	}

	server, err := socks5.New(conf)
	if err != nil {
		log.Fatal(err)
	}

	// Listen on localhost port 8000
	if err := server.ListenAndServe("tcp", "127.0.0.1:8000"); err != nil {
		log.Fatal(err)
	}
}
```

## Docker

The included `Dockerfile` builds the example server (`example/socks5server.go`) into a static binary on a distroless, non-root image:

```sh
docker build -t socks5 .
docker run --rm -p 1080:1080 -e SOCKS5_USER=user -e SOCKS5_PASSWORD=password socks5
curl -x socks5h://user:password@127.0.0.1:1080 https://example.com
```

The server is configured through environment variables:

| Variable | Alias | Description |
|---|---|---|
| `SOCKS5_ADDR` | | Listen address; overrides `PROXY_HOST`/`PROXY_PORT` |
| `PROXY_HOST` | | Listen host (default `0.0.0.0` in the image) |
| `PROXY_PORT` | | Listen port (default `1080` in the image) |
| `SOCKS5_USER` | `PROXY_USER` | Username; enables authentication (strongly recommended) |
| `SOCKS5_PASSWORD` | `PROXY_PASS` | Password |
| `SOCKS5_BIND_IP` | | IP advertised to clients in `UDP ASSOCIATE` replies |
| `SOCKS5_BIND_PORT` | | Fixed UDP relay port for `UDP ASSOCIATE` |
| `SOCKS5_DENY_PRIVATE_IPS` | | Set to `true`/`1` to block loopback, private, and link-local destinations (SSRF protection) |

The `PROXY_*` names match the [`cooolin/socks5`](https://hub.docker.com/r/cooolin/socks5) image, so its `docker run` / compose configuration works unchanged. When both a `SOCKS5_*` name and its alias are set, the `SOCKS5_*` name wins. To use `UDP ASSOCIATE` through Docker port mapping, set `SOCKS5_BIND_PORT` to a fixed port, publish it with `-p <port>:<port>/udp`, and set `SOCKS5_BIND_IP` to an address clients can reach.

## Security Notes

* **Authentication:** By default (`AuthMethods` and `Credentials` unset), the server allows unauthenticated access. Always configure `Credentials` or custom `AuthMethods` when exposing the proxy beyond loopback.
* **SSRF Protection:** Wrap your `RuleSet` with `socks5.DenyPrivateIPs(...)` when proxying untrusted clients to block access to loopback, private networks, CGNAT, NAT64, and link-local cloud metadata endpoints (e.g. `169.254.169.254`).
* **UDP ASSOCIATE:** Leaving `BindPort` as `0` (the default) allocates an ephemeral UDP socket per authenticated session and closes it automatically when the TCP control connection closes. If `BindPort` is set to a fixed port, only datagrams from clients with an active authenticated `UDP ASSOCIATE` TCP session are relayed; all other datagrams are dropped.
* **Timeouts:** `HandshakeTimeout` (default 10s), `DialTimeout` (default 30s), and `UDPTimeout` (default 60s) protect against stalled handshakes and resource exhaustion.


