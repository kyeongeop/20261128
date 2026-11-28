package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestDemoEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var output bytes.Buffer
	if err := runDemo(ctx, &output); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, marker := range []string{
		"consistent=true",
		"fully_effective=false",
		"fully_effective=true",
		"state=rolled_back",
		"per-node rollback verified",
	} {
		if !strings.Contains(text, marker) {
			t.Fatalf("demo output does not contain %q:\n%s", marker, text)
		}
	}
}
