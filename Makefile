BIN    := bin/bitgote
PREFIX ?= /usr/local
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.1.4

.PHONY: test vet fmt-check vuln check build install

test:
	go test -race ./...

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

vuln:
	go run $(GOVULNCHECK) ./...

check: fmt-check vet test vuln

build:
	go build -trimpath -o $(BIN) ./cmd/bitgote

# /usr/local/bin es de root: el agente, que corre con el usuario normal, no puede reemplazar el binario.
install: build
	sudo install -o root -g root -m 0755 $(BIN) $(PREFIX)/bin/bitgote
