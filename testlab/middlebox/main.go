// Command middlebox runs the testlab's ClientHello-dropping proxy.
//
//	middlebox -listen :8443 -backend pq-ready:443 -mode hold|rst|codepoint
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os/signal"
	"syscall"

	"github.com/redteampartners/kemscope/internal/middlebox"
)

func main() {
	listen := flag.String("listen", ":8443", "listen address")
	backend := flag.String("backend", "", "backend host:port")
	mode := flag.String("mode", middlebox.ModeHold, "hold | rst | codepoint")
	limit := flag.Int("limit", 1200, "max ClientHello record length for hold/rst")
	flag.Parse()
	if *backend == "" {
		log.Fatal("-backend is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("middlebox mode=%s limit=%d %s -> %s", *mode, *limit, *listen, *backend)
	p := &middlebox.Proxy{Backend: *backend, Mode: *mode, Limit: *limit, Logf: log.Printf}
	if err := p.Serve(ctx, ln); err != nil {
		log.Fatal(err)
	}
}
