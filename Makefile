# These targets use the local network. See README.md to opt in to a testnet.
SHELL := /bin/bash
NICE := nice -n 5
export GOFLAGS := -p=6

.PHONY: setup build test demo serve e2e-build clean

setup: ## install pinned npm packages (no install scripts)
	cd contracts && npm ci --ignore-scripts --no-audit --no-fund
	cd sdk && npm ci --ignore-scripts --no-audit --no-fund
	cd sdk && npm run --silent build
	cd web && npm ci --ignore-scripts --no-audit --no-fund

build:
	cd sdk && npm run --silent build
	cd web && npm run --silent build
	$(NICE) go build -o bin/wallet ./cmd/wallet

test: build
	@set -o pipefail; \
	(cd contracts && node compile.mjs --check | tail -1) & a=$$!; \
	(cd sdk && npm test --silent | grep -E '^(ok|not ok|# (pass|fail))') & b=$$!; \
	$(NICE) go vet ./contracts ./internal/... ./cmd/... ./tests ./e2e && $(NICE) go test -count=1 -parallel 6 ./contracts ./tests 2>&1 | grep -vE '^(INFO|WARN) '; c=$$?; \
	wait $$a; ra=$$?; wait $$b; rb=$$?; echo "artifacts=$$ra sdk=$$rb go=$$c"; exit $$((ra | rb | c))

demo: build
	./bin/wallet demo

serve: build ## Open http://localhost:8787 locally. Ctrl-C stops both processes.
	@rm -f bin/serve.db*; ./bin/wallet local & n=$$!; trap "kill $$n" EXIT; sleep 3; \
	./bin/wallet serve -db bin/serve.db -web web/dist -dev http://127.0.0.1:18546

e2e-build: build ## cross-compiled browser test, run by e2e/run-from-windows.sh
	GOOS=windows GOARCH=amd64 $(NICE) go test -c -o bin/e2e.exe ./e2e

clean:
	rm -rf bin web/dist sdk/dist
