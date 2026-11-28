package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/demo"
	"local/tlsgateway/internal/gateway"
	"local/tlsgateway/internal/inventory"
	"local/tlsgateway/internal/preview"
	"local/tlsgateway/internal/renewal"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return fmt.Errorf("a subcommand is required")
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "preview":
		return runPreview(args[1:])
	case "renew":
		return runRenew(args[1:])
	case "next":
		return runNext(args[1:])
	case "status":
		return runStatus(args[1:])
	case "init-demo":
		return runInitDemo(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage() {
	fmt.Fprint(os.Stdout, `tls-gateway is a single-process local TLS gateway with gated renewals.

Usage:
  tls-gateway serve     --config config.json
  tls-gateway preview   --config config.json [--cert ID] [--json] [--no-persist]
  tls-gateway renew     --config config.json [--cert ID] [--json]
  tls-gateway next      --config config.json [--json]
  tls-gateway status    --config config.json [--json]
  tls-gateway init-demo --dir demo [--force]
`)
}

func runInitDemo(args []string) error {
	fs := flag.NewFlagSet("init-demo", flag.ContinueOnError)
	dir := fs.String("dir", "demo", "directory for generated demo PKI and config")
	force := fs.Bool("force", false, "write into a non-empty directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := demo.Init(*dir, *force); err != nil {
		return err
	}
	fmt.Printf("demo environment created in %s\n", *dir)
	fmt.Printf("config: %s\n", *dir+"/config.json")
	fmt.Printf("next:   tls-gateway preview --config %s/config.json\n", *dir)
	return nil
}

func runPreview(args []string) error {
	fs := flag.NewFlagSet("preview", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "path to gateway config")
	certID := fs.String("cert", "", "certificate id (default: next due certificate)")
	jsonOut := fs.Bool("json", false, "print JSON result")
	noPersist := fs.Bool("no-persist", false, "do not store the result for the renewal gate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	engine := preview.NewEngine(cfg)
	engine.Persist = !*noPersist
	result, err := engine.Run(context.Background(), *certID)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(result)
	}
	printPreviewResult(result)
	return nil
}

func runRenew(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "path to gateway config")
	certID := fs.String("cert", "", "certificate id (default: next due certificate)")
	jsonOut := fs.Bool("json", false, "print JSON result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	result, err := renewal.NewManager(cfg).Renew(context.Background(), *certID)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(result)
	}
	fmt.Println(result.Summary())
	fmt.Printf("preview: %s\n", result.PreviewResultID)
	fmt.Printf("cert:    %s\n", result.CertFile)
	fmt.Printf("key:     %s\n", result.KeyFile)
	return nil
}

func runNext(args []string) error {
	fs := flag.NewFlagSet("next", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "path to gateway config")
	jsonOut := fs.Bool("json", false, "print JSON result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	entry, err := inventory.NextRenewal(cfg, time.Now())
	if err != nil {
		return err
	}
	value := map[string]any{
		"certificate_id": entry.Config.ID,
		"not_after":      entry.Chain.Leaf.NotAfter.UTC(),
		"renew_before":   entry.Config.RenewBefore,
		"dns_names":      entry.Chain.Leaf.DNSNames,
	}
	if *jsonOut {
		return printJSON(value)
	}
	fmt.Printf("%s expires %s (renew window starts %s)\n",
		entry.Config.ID,
		entry.Chain.Leaf.NotAfter.UTC().Format(time.RFC3339),
		entry.Chain.Leaf.NotAfter.Add(-entry.Config.RenewBeforeDuration()).UTC().Format(time.RFC3339),
	)
	return nil
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "path to gateway config")
	jsonOut := fs.Bool("json", false, "print JSON result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	statuses := inventory.Snapshot(cfg, time.Now())
	if *jsonOut {
		return printJSON(statuses)
	}
	fmt.Printf("%-16s %-22s %-22s %s\n", "ID", "NOT_AFTER", "RENEW_AFTER", "DUE")
	for _, status := range statuses {
		if status.Error != "" {
			fmt.Printf("%-16s ERROR: %s\n", status.ID, status.Error)
			continue
		}
		fmt.Printf("%-16s %-22s %-22s %t\n",
			status.ID,
			status.NotAfter.Format(time.RFC3339),
			status.RenewAfter.Format(time.RFC3339),
			status.Due,
		)
	}
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "path to gateway config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	service, err := gateway.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("TLS gateway listening on https://%s", cfg.Listen)
	log.Printf("admin API listening on http://%s", cfg.AdminListen)
	return service.Serve(ctx)
}

func printPreviewResult(result *preview.Result) {
	fmt.Printf("dry-run %s for %s\n", result.Status, result.CertificateID)
	fmt.Printf("  result:    %s\n", result.ResultID)
	fmt.Printf("  input:     %s\n", result.InputDigest)
	fmt.Printf("  source:    serial %s, expires %s\n", result.Source.SerialNumber, result.Source.NotAfter)
	fmt.Printf("  candidate: serial %s, valid %s to %s\n",
		result.Candidate.SerialNumber, result.Candidate.NotBefore, result.Candidate.NotAfter)
	fmt.Printf("  temp chain: %s\n", result.Candidate.ChainSHA256)
	fmt.Printf("affected clients (%d):\n", len(result.AffectedClients))
	for _, client := range result.AffectedClients {
		scope := "required"
		if !client.Required {
			scope = "optional"
		}
		version := client.TLSVersion
		if version == "" {
			version = "-"
		}
		line := fmt.Sprintf("  %-4s %-16s [%s] %s", client.Status, client.ClientID, scope, version)
		if client.ALPN != "" {
			line += " alpn=" + client.ALPN
		}
		if client.Reason != "" {
			line += " reason=" + client.Reason
		}
		fmt.Println(line)
	}
	for _, warning := range result.Warnings {
		fmt.Printf("warning: %s\n", warning)
	}
	if !result.Passed {
		fmt.Printf("blocked: %d required client failure(s)\n", len(result.BlockingFailures))
	}
}

func printJSON(value any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}
