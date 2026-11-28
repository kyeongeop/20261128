package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"

	"tlsgateway"
)

func main() {
	fixturesDir := flag.String("fixtures", "testdata", "local policy/certificate fixture directory")
	address := flag.String("listen", "127.0.0.1:8443", "local listen address")
	flag.Parse()

	fixtures, err := gateway.LoadLocalFixtures(*fixturesDir)
	if err != nil {
		fatalf("%v", err)
	}
	tlsGateway, err := gateway.NewGateway(fixtures.Matrix, fixtures.Certificates, gateway.GatewayOptions{})
	if err != nil {
		fatalf("%v", err)
	}
	listener, err := net.Listen("tcp", *address)
	if err != nil {
		fatalf("%v", err)
	}
	log.Printf("local TLS gateway listening on %s (%d domains)", listener.Addr(), len(fixtures.Matrix.Domains))
	if err := tlsGateway.Serve(listener); err != nil {
		fatalf("%v", err)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "tls-gateway: "+format+"\n", args...)
	os.Exit(1)
}
