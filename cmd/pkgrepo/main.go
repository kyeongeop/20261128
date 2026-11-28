// Command pkgrepo runs the local package repository server and manages its
// scoped tokens and audit log. All data stays on the local filesystem.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"pkgrepo/internal/audit"
	"pkgrepo/internal/repo"
	"pkgrepo/internal/scope"
	"pkgrepo/internal/server"
	"pkgrepo/internal/token"
)

const defaultMaxUpload int64 = 512 << 20 // 512 MiB

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "token":
		err = runToken(os.Args[2:])
	case "audit":
		err = runAudit(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgrepo: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `pkgrepo - local scoped package repository

Usage:
  pkgrepo serve --addr :8080 --data ./data
  pkgrepo token create --purpose readonly|publish|revoke --namespace <prefix> [--package <glob>] [--desc <text>]
  pkgrepo token create --purpose custom --action read --action publish --namespace <prefix> [--package <glob>]
  pkgrepo token list
  pkgrepo token revoke --id <token id>
  pkgrepo audit list [--data ./data]
`)
}

func runServe(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := flags.String("addr", ":8080", "listen address")
	dataDir := flags.String("data", "./data", "repository data directory")
	maxUpload := flags.Int64("max-upload", defaultMaxUpload, "maximum tarball upload size in bytes")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := prepareDataDir(*dataDir); err != nil {
		return err
	}
	tokens, err := token.New(*dataDir)
	if err != nil {
		return err
	}
	packages, err := repo.New(*dataDir)
	if err != nil {
		return err
	}
	auditLog, err := audit.New(*dataDir)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "pkgrepo ", log.LstdFlags|log.LUTC)
	handler := server.New(tokens, packages, auditLog, logger, *maxUpload)
	logger.Printf("listening on %s, data dir %s", *addr, *dataDir)
	return http.ListenAndServe(*addr, handler.Handler())
}

func prepareDataDir(dataDir string) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	return os.MkdirAll(abs, 0o700)
}

func runToken(args []string) error {
	if len(args) == 0 {
		return errors.New("expected 'create', 'list' or 'revoke'")
	}
	switch args[0] {
	case "create":
		return runTokenCreate(args[1:])
	case "list":
		return runTokenList(args[1:])
	case "revoke":
		return runTokenRevoke(args[1:])
	default:
		return fmt.Errorf("unknown token subcommand %q", args[0])
	}
}

type stringList []string

func (list *stringList) String() string { return strings.Join(*list, ",") }
func (list *stringList) Set(value string) error {
	*list = append(*list, value)
	return nil
}

func runTokenCreate(args []string) error {
	flags := flag.NewFlagSet("token create", flag.ContinueOnError)
	dataDir := flags.String("data", "./data", "repository data directory")
	purpose := flags.String("purpose", "", "readonly, publish, revoke or custom")
	namespace := flags.String("namespace", "", "namespace prefix the token is confined to")
	packageGlob := flags.String("package", "", "optional package name glob")
	description := flags.String("desc", "", "human readable description")
	var actions stringList
	flags.Var(&actions, "action", "explicit action for custom purpose (repeatable): read, publish, revoke")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *purpose == "" {
		return errors.New("--purpose is required")
	}
	if err := scope.ValidatePrefix(*namespace); err != nil {
		return fmt.Errorf("namespace: %w", err)
	}
	if err := scope.ValidatePattern(*packageGlob); err != nil {
		return fmt.Errorf("package pattern: %w", err)
	}

	var resolved []string
	switch *purpose {
	case scope.PurposeReadonly, scope.PurposePublish, scope.PurposeRevoke:
		var err error
		resolved, err = scope.PurposeActions(*purpose)
		if err != nil {
			return err
		}
		if len(actions) > 0 {
			return errors.New("--action is only valid with --purpose custom")
		}
	case scope.PurposeCustom:
		if len(actions) == 0 {
			return errors.New("custom purpose requires at least one --action")
		}
		for _, action := range actions {
			if err := scope.ValidateAction(action); err != nil {
				return err
			}
		}
		resolved = dedupe(actions)
	default:
		return scope.ErrInvalidPurpose
	}

	if err := prepareDataDir(*dataDir); err != nil {
		return err
	}
	store, err := token.New(*dataDir)
	if err != nil {
		return err
	}
	created, err := store.Create(*purpose, resolved, *namespace, *packageGlob, *description)
	if err != nil {
		return err
	}
	auditLog, err := audit.New(*dataDir)
	if err != nil {
		return err
	}
	_ = auditLog.Append(audit.Event{
		TokenID:    created.Record.ID,
		Purpose:    created.Record.Purpose,
		Action:     "token.create",
		Namespace:  created.Record.Namespace,
		Name:       created.Record.PackageGlob,
		Outcome:    audit.OutcomeSuccess,
		StatusCode: 0,
	})

	output := map[string]any{
		"id":          created.Record.ID,
		"secret":      created.Secret,
		"purpose":     created.Record.Purpose,
		"actions":     created.Record.Actions,
		"namespace":   created.Record.Namespace,
		"package":     created.Record.PackageGlob,
		"description": created.Record.Description,
		"created_at":  created.Record.CreatedAt,
	}
	encoded, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	fmt.Fprintln(os.Stderr, "store the secret now; it is not written to disk and cannot be retrieved")
	return nil
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func runTokenList(args []string) error {
	flags := flag.NewFlagSet("token list", flag.ContinueOnError)
	dataDir := flags.String("data", "./data", "repository data directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	store, err := token.New(*dataDir)
	if err != nil {
		return err
	}
	records, err := store.List()
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	return nil
}

func runTokenRevoke(args []string) error {
	flags := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	dataDir := flags.String("data", "./data", "repository data directory")
	id := flags.String("id", "", "token id to revoke")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("--id is required")
	}
	store, err := token.New(*dataDir)
	if err != nil {
		return err
	}
	if err := store.Revoke(*id); err != nil {
		return err
	}
	auditLog, err := audit.New(*dataDir)
	if err != nil {
		return err
	}
	_ = auditLog.Append(audit.Event{
		TokenID:    *id,
		Action:     "token.revoke",
		Outcome:    audit.OutcomeSuccess,
		StatusCode: 0,
	})
	fmt.Printf("revoked %s\n", *id)
	return nil
}

func runAudit(args []string) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("expected 'audit list'")
	}
	flags := flag.NewFlagSet("audit list", flag.ContinueOnError)
	dataDir := flags.String("data", "./data", "repository data directory")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	auditLog, err := audit.New(*dataDir)
	if err != nil {
		return err
	}
	events, err := auditLog.ReadAll()
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	return nil
}
