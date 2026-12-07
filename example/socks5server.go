package main

import (
	"log"
	"net"
	"os"
	"strconv"

	"github.com/Minc3/socks5"
)

// Configuration is read from the environment so the same binary works both
// locally and inside a container:
//
//	SOCKS5_ADDR      listen address; overrides PROXY_HOST/PROXY_PORT (default "127.0.0.1:8000")
//	PROXY_HOST       listen host, used when SOCKS5_ADDR is unset (default "127.0.0.1")
//	PROXY_PORT       listen port, used when SOCKS5_ADDR is unset (default "8000")
//	SOCKS5_USER      username; enables RFC 1929 auth together with SOCKS5_PASSWORD (alias: PROXY_USER)
//	SOCKS5_PASSWORD  password for SOCKS5_USER (alias: PROXY_PASS)
//	SOCKS5_BIND_IP          IP advertised to clients in UDP ASSOCIATE replies (default "127.0.0.1")
//	SOCKS5_BIND_PORT        fixed UDP relay port for UDP ASSOCIATE (default 0 = ephemeral per session)
//	SOCKS5_DENY_PRIVATE_IPS if truthy (e.g. "1", "true"), block loopback/private/link-local targets (SSRF protection)
//
// The PROXY_* names are accepted for drop-in compatibility with the
// cooolin/socks5 Docker image; the SOCKS5_* names take precedence when both are set.
func main() {
	addr := os.Getenv("SOCKS5_ADDR")
	if addr == "" {
		addr = net.JoinHostPort(getenv("PROXY_HOST", "127.0.0.1"), getenv("PROXY_PORT", "8000"))
	}

	conf := &socks5.Config{
		BindIP: net.IPv4(127, 0, 0, 1),
	}

	if v := os.Getenv("SOCKS5_BIND_IP"); v != "" {
		ip := net.ParseIP(v)
		if ip == nil {
			log.Fatalf("invalid SOCKS5_BIND_IP: %q", v)
		}
		conf.BindIP = ip
	}

	if v := os.Getenv("SOCKS5_BIND_PORT"); v != "" {
		port, err := strconv.Atoi(v)
		if err != nil {
			log.Fatalf("invalid SOCKS5_BIND_PORT: %q", v)
		}
		conf.BindPort = port
	}

	if v := os.Getenv("SOCKS5_DENY_PRIVATE_IPS"); v != "" {
		deny, err := strconv.ParseBool(v)
		if err != nil {
			log.Fatalf("invalid SOCKS5_DENY_PRIVATE_IPS: %q", v)
		}
		if deny {
			conf.Rules = socks5.DenyPrivateIPs(socks5.PermitAll())
		}
	}

	user := getenv("SOCKS5_USER", os.Getenv("PROXY_USER"))
	pass := getenv("SOCKS5_PASSWORD", os.Getenv("PROXY_PASS"))
	switch {
	case user != "" && pass != "":
		if len(user) > 255 || len(pass) > 255 {
			log.Fatal("username and password must each be at most 255 bytes (RFC 1929)")
		}
		conf.Credentials = socks5.StaticCredentials{user: pass}
	case user != "" || pass != "":
		log.Fatal("a username and password must be set together (SOCKS5_USER/SOCKS5_PASSWORD or PROXY_USER/PROXY_PASS)")
	default:
		log.Printf("warning: no credentials configured, accepting unauthenticated clients on %s", addr)
	}

	server, err := socks5.New(conf)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("SOCKS5 proxy listening on %s", addr)
	if err := server.ListenAndServe("tcp", addr); err != nil {
		log.Fatal(err)
	}
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
