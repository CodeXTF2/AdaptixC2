OUT ?= dist/open_malleable_agent_go
TRANSPORT ?= OpenMalleableTCP
PROFILE_HEX ?=

.PHONY: all clean test verify build-transports

all: $(OUT)

$(OUT): *.go go.mod
	@mkdir -p $(dir $(OUT))
	@GOWORK=off go build -trimpath -tags=netgo -ldflags="-s -w -X 'main.defaultTransport=$(TRANSPORT)' -X 'main.embeddedProfileHex=$(PROFILE_HEX)'" -o $(OUT) .

test:
	@GOWORK=off go test ./...

build-transports:
	@$(MAKE) OUT=dist/test_agent_http TRANSPORT=OpenMalleableHTTP
	@$(MAKE) OUT=dist/test_agent_tcp TRANSPORT=OpenMalleableTCP
	@$(MAKE) OUT=dist/test_agent_dns TRANSPORT=OpenMalleableDNS

verify: test build-transports

clean:
	@rm -rf dist
