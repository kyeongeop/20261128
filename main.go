package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	certPath := flag.String("cert", "cert.pem", "certificate file (PEM)")
	keyPath := flag.String("key", "key.pem", "private key file (PEM)")
	interval := flag.Duration("poll", 500*time.Millisecond, "certificate poll interval")
	flag.Parse()

	reloader := NewReloader(*certPath, *keyPath)
	if err := reloader.Load(); err != nil {
		log.Fatalf("tlsrelay: initial certificate load failed: %v", err)
	}
	log.Printf("tlsrelay: initial certificate loaded (serial=%s)",
		reloader.Current().Leaf.SerialNumber)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go reloader.Watch(ctx, *interval)

	tlsCfg := &tls.Config{GetCertificate: reloader.GetCertificate}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("tlsrelay: listen: %v", err)
	}
	log.Printf("tlsrelay: serving TLS on %s", ln.Addr())

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				log.Printf("tlsrelay: shutting down")
				return
			}
			log.Printf("tlsrelay: accept: %v", err)
			continue
		}
		go serve(tls.Server(conn, tlsCfg))
	}
}

// serve completes the handshake with the certificate snapshot taken at
// handshake time, then echoes until the client disconnects. In-flight
// connections are never interrupted by a certificate reload.
func serve(conn *tls.Conn) {
	defer conn.Close()
	if err := conn.Handshake(); err != nil {
		log.Printf("tlsrelay: handshake from %s: %v", conn.RemoteAddr(), err)
		return
	}
	if _, err := io.Copy(conn, conn); err != nil && !errors.Is(err, io.EOF) {
		log.Printf("tlsrelay: connection %s: %v", conn.RemoteAddr(), err)
	}
}
