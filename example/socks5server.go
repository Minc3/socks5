package main

import (
	"log"
	"net"

	"github.com/Minc3/socks5"
)

func main() {
	conf := &socks5.Config{
		BindIP: net.IPv4(127, 0, 0, 1),
	}
	server, err := socks5.New(conf)
	if err != nil {
		log.Fatal(err)
	}

	// Create SOCKS5 proxy on localhost port 8000
	if err := server.ListenAndServe("tcp", "127.0.0.1:8000"); err != nil {
		log.Fatal(err)
	}
}
