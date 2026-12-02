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
//	SOCKS5_ADDR      listen address (default "127.0.0.1:8000")
//	SOCKS5_USER      username; enables RFC 1929 auth together with SOCKS5_PASSWORD
//	SOCKS5_PASSWORD  password for SOCKS5_USER
//	SOCKS5_BIND_IP   IP advertised to clients in UDP ASSOCIATE replies (default "127.0.0.1")
//	SOCKS5_BIND_PORT fixed UDP relay port for UDP ASSOCIATE (default 0 = ephemeral per session)
func main() {
	addr := getenv("SOCKS5_ADDR", "127.0.0.1:8000")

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

	user, pass := os.Getenv("SOCKS5_USER"), os.Getenv("SOCKS5_PASSWORD")
	switch {
	case user != "" && pass != "":
		conf.Credentials = socks5.StaticCredentials{user: pass}
	case user != "" || pass != "":
		log.Fatal("SOCKS5_USER and SOCKS5_PASSWORD must be set together")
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
