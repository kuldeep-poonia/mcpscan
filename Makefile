.PHONY: all build test clean run cross-build checksums

BINARY_NAME=mcpscan
DIST_DIR=dist

all: build test

build:
	go build -o $(BINARY_NAME) .

test:
	go test -v ./...

clean:
	go clean
	rm -rf $(BINARY_NAME) $(BINARY_NAME).exe $(DIST_DIR)

run: build
	./$(BINARY_NAME) --help

cross-build:
	mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o $(DIST_DIR)/mcpscan-linux-amd64 .
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o $(DIST_DIR)/mcpscan-darwin-amd64 .
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -ldflags="-s -w" -o $(DIST_DIR)/mcpscan-darwin-arm64 .
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o $(DIST_DIR)/mcpscan-windows-amd64.exe .

checksums: cross-build
	cd $(DIST_DIR) && (sha256sum mcpscan-* > SHA256SUMS.txt 2>/dev/null || shasum -a 256 mcpscan-* > SHA256SUMS.txt)
