BINARY := bin/kubeguard
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test vet run clean

build:
	go build -ldflags "-X main.version=$(VERSION)" -o $(BINARY) ./cmd/kubeguard

test:
	go test ./...

vet:
	go vet ./...

run: build
	./$(BINARY) examples/

clean:
	rm -rf bin
