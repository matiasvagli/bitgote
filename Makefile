BIN    := bin/bitgote
PREFIX ?= /usr/local
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.1.4

.PHONY: test test-kdf vet fmt-check vuln check build install uninstall

# bitgote_fastkdf baja el costo de scrypt para que los tests de cli no pasen
# el timeout de go test (ver internal/vault/fastkdf.go). Nunca va en build ni install.
test:
	go test -race -tags bitgote_fastkdf ./...

# Lo que test no puede ver: el factor real de las bóvedas y que un binario con el tag no arranca.
# -count=1: el test compila cmd/bitgote aparte y go test no ve los archivos de ese build.
# Se exige el PASS de cada uno: con GOFLAGS=-tags=bitgote_fastkdf el archivo no se compila y
# go test saldría en verde con "no tests to run".
test-kdf:
	@out=$$(go test -race -count=1 -v -run '^(TestDefaultWorkFactor|TestFastKDFRefusesToRunOutsideTests)$$' ./internal/vault/ 2>&1); \
	status=$$?; echo "$$out"; \
	[ $$status -eq 0 ] || exit $$status; \
	for t in TestDefaultWorkFactor TestFastKDFRefusesToRunOutsideTests; do \
		echo "$$out" | grep -q -- "--- PASS: $$t " || { echo "test-kdf: $$t no corrió"; exit 1; }; \
	done

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

vuln:
	go run $(GOVULNCHECK) ./...

check: fmt-check vet test test-kdf vuln

build:
	go build -trimpath -o $(BIN) ./cmd/bitgote

SHORT := $(PREFIX)/bin/btg

# /usr/local/bin es de root: el agente, que corre con el usuario normal, no puede reemplazar el binario.
# btg es el nombre corto: un enlace al mismo binario. Si ya hay un btg que no es nuestro, no se toca.
install: build
	sudo install -o root -g root -m 0755 "$(BIN)" "$(PREFIX)/bin/bitgote"
	@if [ -e "$(SHORT)" ] || [ -L "$(SHORT)" ]; then \
		[ "$$(readlink "$(SHORT)")" = bitgote ] || echo "make install: $(SHORT) ya existe y no es de BitGoTe; no se crea el nombre corto" >&2; \
	else \
		sudo ln -s bitgote "$(SHORT)"; \
	fi

# Solo el binario. Lo que armó bitgote setup se deshace con bitgote setup --undo, antes de esto.
uninstall:
	sudo rm -f "$(PREFIX)/bin/bitgote"
	@if [ "$$(readlink "$(SHORT)")" = bitgote ]; then sudo rm -f "$(SHORT)"; fi
