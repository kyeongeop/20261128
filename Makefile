.PHONY: all build test test-race demo clean

all: build test

build:
	go build ./...

test:
	go test ./...

test-race:
	go test -race ./...

demo:
	go run ./cmd/gateway demo

clean:
	rm -rf bin
