# Carteiro: alvos de desenvolvimento.
#   make test   testes com -race
#   make vet    go vet
#   make fmt    gofmt -w (e falha se algo mudou com CHECK=1)
#   make build  binário local em bin/carteiro
#   make cross  binários de release em dist/ (scripts/build.sh)
#   make fuzz   roda cada alvo de fuzzing por FUZZTIME (padrão 30s)

GO       ?= go
FUZZTIME ?= 30s
VERSION  := $(shell git describe --always --dirty 2>/dev/null || echo dev)

.PHONY: all test vet fmt build cross fuzz check

all: vet test build

test:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
ifeq ($(CHECK),1)
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt pendente:"; echo "$$out"; exit 1; fi
else
	gofmt -w .
endif

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/carteiro ./cmd/carteiro

cross:
	bash scripts/build.sh

fuzz:
	bash scripts/fuzz.sh $(FUZZTIME)

# Todos os checks do gate da onda 1.
check:
	$(MAKE) fmt CHECK=1
	$(MAKE) vet
	$(MAKE) test
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 $(GO) build ./...
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build ./...
	$(MAKE) cross
