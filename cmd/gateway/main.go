package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"local-tls-gateway/internal/gateway"
	"local-tls-gateway/internal/pki"
	"local-tls-gateway/internal/registration"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)
	if err := run(); err != nil {
		logger.Error("gateway stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		address    = flag.String("addr", "127.0.0.1:8443", "TLS listen address")
		stateDir   = flag.String("state-dir", ".gateway-state", "directory containing the local CA")
		adminToken = flag.String("admin-token", os.Getenv("GATEWAY_ADMIN_TOKEN"), "admin bearer token")
		hosts      = flag.String("server-hosts", "localhost,127.0.0.1,::1", "comma-separated TLS server SANs")
	)
	flag.Parse()

	if *adminToken == "" {
		return errors.New("set -admin-token or GATEWAY_ADMIN_TOKEN")
	}
	authority, err := loadOrCreateAuthority(*stateDir)
	if err != nil {
		return err
	}
	serverHosts, err := parseHosts(*hosts)
	if err != nil {
		return err
	}
	serverCertificate, err := authority.IssueServerCertificate(serverHosts, 30*24*time.Hour)
	if err != nil {
		return err
	}
	manager, err := registration.NewManager(authority)
	if err != nil {
		return err
	}
	server, err := gateway.New(gateway.Config{
		Authority:  authority,
		Enrollment: manager,
		AdminToken: *adminToken,
		Logger:     slog.Default(),
	})
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()

	slog.Info("local TLS gateway listening",
		"address", listener.Addr().String(),
		"ca_certificate", filepath.Join(*stateDir, "ca.crt"),
	)
	return server.ServeTLS(listener, serverCertificate)
}

func loadOrCreateAuthority(stateDir string) (*pki.Authority, error) {
	certPath := filepath.Join(stateDir, "ca.crt")
	keyPath := filepath.Join(stateDir, "ca.key")
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)

	certExists := certErr == nil
	keyExists := keyErr == nil
	if certExists != keyExists {
		return nil, fmt.Errorf("CA state is incomplete: %s and %s must both exist", certPath, keyPath)
	}
	if certExists {
		authority, err := pki.LoadAuthority(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("load CA from %s: %w", stateDir, err)
		}
		return authority, nil
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read CA state: %v; %v", certErr, keyErr)
	}

	authority, err := pki.NewAuthority("local-tls-gateway CA")
	if err != nil {
		return nil, err
	}
	keyPEM, err = authority.KeyPEM()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create CA directory: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write CA private key: %w", err)
	}
	if err := os.WriteFile(certPath, authority.CertificatePEM(), 0o644); err != nil {
		return nil, fmt.Errorf("write CA certificate: %w", err)
	}
	slog.Info("created local certificate authority", "directory", stateDir)
	return authority, nil
}

func parseHosts(value string) ([]string, error) {
	var hosts []string
	for _, host := range strings.Split(value, ",") {
		host = strings.TrimSpace(host)
		if host != "" {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return nil, errors.New("at least one server host is required")
	}
	return hosts, nil
}
