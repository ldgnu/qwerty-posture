SHELL := /bin/sh
GO ?= go
VERSION ?= 0.1.0
BIN := build/qwerty-posture
export CGO_ENABLED ?= 0
export GOMAXPROCS ?= 2

.PHONY: all preflight build test vet verify clean

all: build

# Guardrails de recursos antes de compilar/testear: RAM, disco, emerge y versión de Go.
preflight:
	@if [ -r /proc/meminfo ]; then \
		avail=$$(awk '/^MemAvailable:/ {print $$2}' /proc/meminfo); \
		if [ -n "$$avail" ] && [ "$$avail" -lt 524288 ]; then \
			echo "preflight: necesito 512 MiB de RAM disponible, hay $$((avail/1024)) MiB" >&2; exit 1; \
		fi; \
	fi
	@for d in . /tmp $${TMPDIR:-}; do \
		[ -n "$$d" ] || continue; \
		[ -d "$$d" ] || continue; \
		free=$$(df -Pk "$$d" | awk 'NR==2 {print $$4}'); \
		if [ -n "$$free" ] && [ "$$free" -lt 1048576 ]; then \
			echo "preflight: necesito 1024 MiB libres en $$d, hay $$((free/1024)) MiB" >&2; exit 1; \
		fi; \
	done
	@active=""; \
	for p in /proc/[0-9]*/comm; do \
		[ -r "$$p" ] || continue; \
		c=$$(cat "$$p" 2>/dev/null || true); \
		case "$$c" in emerge|ebuild|emerge-*) active="$$c $$p";; esac; \
	done; \
	if [ -n "$$active" ] || [ -e /var/lock/portage ]; then \
		echo "preflight: emerge/portage activo ($$active); espero hasta $${WAIT_EMERGE:-300}s" >&2; \
		waited=0; limit=$${WAIT_EMERGE:-300}; \
		while [ -n "$$active" ] || [ -e /var/lock/portage ]; do \
			if [ "$$waited" -ge "$$limit" ]; then echo "preflight: emerge sigue activo; aborto" >&2; exit 1; fi; \
			sleep 5; waited=$$((waited+5)); \
			active=""; \
			for p in /proc/[0-9]*/comm; do \
				[ -r "$$p" ] || continue; \
				c=$$(cat "$$p" 2>/dev/null || true); \
				case "$$c" in emerge|ebuild|emerge-*) active="$$c $$p";; esac; \
			done; \
		done; \
	fi
	@command -v $(GO) >/dev/null 2>&1 || { echo "preflight: go no está disponible" >&2; exit 1; }
	@ver=$$($(GO) version | sed -n 's/.*go\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p'); \
	if [ -z "$$ver" ] || [ "$$(echo $$ver | awk '{print $$1}')" -lt 1 ] || { [ "$$(echo $$ver | awk '{print $$1}')" -eq 1 ] && [ "$$(echo $$ver | awk '{print $$2}')" -lt 27 ]; }; then \
		echo "preflight: necesito Go >= 1.27 ($$($(GO) version))" >&2; exit 1; \
	fi

build: preflight
	@mkdir -p build
	CGO_ENABLED=0 GOMAXPROCS=2 $(GO) build -p 2 -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/qwerty-posture
	./scripts/verify-static.sh $(BIN)

test: preflight
	CGO_ENABLED=0 GOMAXPROCS=2 $(GO) test -p 2 -count=1 ./...

vet: preflight
	CGO_ENABLED=0 GOMAXPROCS=2 $(GO) vet -p 2 ./...

verify: build test vet

clean:
	rm -rf build
