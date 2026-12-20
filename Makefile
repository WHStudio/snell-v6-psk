APP     := snell-v6-psk
VERSION ?= 1.0.0
LDFLAGS := -s -w -X main.Version=$(VERSION)
DIST    := dist

.PHONY: all build test bench vet build-all clean

all: build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(APP) ./cmd/snell-v6-psk

test:
	go test -v -race ./...

bench:
	go test -bench=. -benchmem ./internal/snellv6

vet:
	go vet ./...

build-all: clean
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(APP)-linux-amd64        ./cmd/snell-v6-psk
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(APP)-linux-arm64        ./cmd/snell-v6-psk
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(APP)-darwin-amd64       ./cmd/snell-v6-psk
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(APP)-darwin-arm64       ./cmd/snell-v6-psk
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(APP)-windows-amd64.exe  ./cmd/snell-v6-psk
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(APP)-windows-arm64.exe  ./cmd/snell-v6-psk
	cd $(DIST) && sha256sum $(APP)-* > SHA256SUMS.txt

clean:
	rm -rf $(APP) $(APP).exe $(DIST)
