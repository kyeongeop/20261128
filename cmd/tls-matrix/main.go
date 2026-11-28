package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"tlsgateway"
)

func main() {
	fixturesDir := flag.String("fixtures", "testdata", "local policy/certificate fixture directory")
	jsonOutput := flag.Bool("json", false, "emit scenario results as JSON")
	flag.Parse()

	fixtures, err := gateway.LoadLocalFixtures(*fixturesDir)
	if err != nil {
		fatalf("%v", err)
	}
	matrix, err := gateway.NewGateway(fixtures.Matrix, fixtures.Certificates, gateway.GatewayOptions{})
	if err != nil {
		fatalf("%v", err)
	}
	scenarios, err := gateway.BuiltinScenarios(fixtures.CAPEM)
	if err != nil {
		fatalf("%v", err)
	}
	results, runErr := gateway.RunScenarios(context.Background(), matrix, scenarios)
	if *jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(results); err != nil {
			fatalf("%v", err)
		}
	} else {
		printTable(results)
	}
	if runErr != nil {
		fatalf("%v", runErr)
	}
}

func printTable(results []gateway.ScenarioResult) {
	writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "SCENARIO\tDOMAIN\tEXPECTED\tOUTCOME\tTLS\tCIPHER\tCERT\tDETAIL")
	for _, result := range results {
		status := "PASS"
		if !result.Pass() {
			status = "FAIL"
		}
		version := gateway.VersionName(result.Version)
		if result.Version == 0 {
			version = "-"
		}
		cipher := gateway.CipherSuiteName(result.CipherSuite)
		if result.CipherSuite == 0 {
			cipher = "-"
		}
		certType := string(result.CertificateType)
		if certType == "" {
			certType = "-"
		}
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s (%s)\t%s\t%s\t%s\t%s\n",
			result.Scenario, result.Domain, result.Expected, result.Outcome, status,
			version, cipher, certType, result.Reason)
	}
	_ = writer.Flush()
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "tls-matrix: "+format+"\n", args...)
	os.Exit(1)
}
