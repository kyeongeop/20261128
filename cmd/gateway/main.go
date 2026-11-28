// Command gateway is a local TLS gateway that routes certificates by
// client SNI. Configuration reloads on SIGHUP; new handshakes use the
// new table while established connections keep their original choice.
package main

import (
	"crypto/tls"
	"flag"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"snigateway/internal/router"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8443", "listen address")
	configPath := flag.String("config", "config/routes.json", "routing config file")
	debug := flag.Bool("debug", false, "enable debug logging (SNI selection decisions)")
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	rt := router.NewRouter(logger)
	if err := rt.LoadConfig(*configPath); err != nil {
		logger.Error("load config", "err", err)
		os.Exit(1)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP)
	go func() {
		for range sig {
			if err := rt.LoadConfig(*configPath); err != nil {
				logger.Error("reload config, keeping previous", "err", err)
			} else {
				logger.Info("config reloaded", "path", *configPath)
			}
		}
	}()

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		logger.Error("listen", "err", err)
		os.Exit(1)
	}
	logger.Info("gateway listening", "addr", ln.Addr().String())

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: rt.GetCertificate,
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			logger.Error("accept", "err", err)
			continue
		}
		go serve(tlsCfg, conn, logger)
	}
}

// serve terminates TLS and echoes a greeting identifying the served
// certificate, so clients can verify which route was selected.
func serve(cfg *tls.Config, conn net.Conn, logger *slog.Logger) {
	defer conn.Close()
	tlsConn := tls.Server(conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		logger.Debug("handshake failed", "remote", conn.RemoteAddr(), "err", err)
		return
	}
	state := tlsConn.ConnectionState()
	io.WriteString(tlsConn, "sni="+state.ServerName+" negotiated="+tls.VersionName(state.Version)+"\n")
	io.Copy(tlsConn, tlsConn)
}
