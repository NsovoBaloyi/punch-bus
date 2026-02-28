ARTIFACT_NAME := punch-bus

GOCMD := go
GOBUILD := $(GOCMD) build
GOMOD := $(GOCMD) mod
GOTEST := $(GOCMD) test

build:
	@echo "Building ${ARTIFACT_NAME}..."
	CGO_ENABLED=0 $(GOBUILD) -o bin/${ARTIFACT_NAME} cmd/${ARTIFACT_NAME}/main.go

test: GOFLAGS = -race -v -timeout 30m -count 1
test:
	$(GOTEST) $(GOFLAGS) ./...

run:
	$(GOCMD) run cmd/${ARTIFACT_NAME}/main.go

tidy:
	$(GOMOD) tidy

download:
	$(GOMOD) download

verify: download
	$(GOMOD) verify
