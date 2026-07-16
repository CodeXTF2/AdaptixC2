PLUGIN := agent_openmalleable_go.so
SRCS   := pl_main.go pl_packer.go pl_utils.go
EXTRA  := config.yaml ax_config.axs
GO_AGENT_DIR := src_agent_go

# Adaptix loads extenders as host-side Go plugins. This .so is not the
# generated native Go agent payload built by BuildPayload.

.PHONY: all clean agent FORCE
all: dist/$(PLUGIN) $(addprefix dist/,$(EXTRA)) agent

dist:
	@mkdir -p dist

dist/$(PLUGIN): FORCE $(SRCS) go.mod go.sum Makefile | dist
	@echo "    * Building $(PLUGIN) plugin"
	@GOWORK=off GOEXPERIMENT=jsonv2,greenteagc go build -buildmode=plugin -ldflags="-s -w" -o $@ $(SRCS)
	@echo "      done..."

dist/%: % | dist
	@cp $< $@

agent: | dist
	@echo "    * Packaging native Go agent source"
	@$(MAKE) -C $(GO_AGENT_DIR) --no-print-directory clean
	@rm -rf dist/$(GO_AGENT_DIR).new
	@cp -a $(GO_AGENT_DIR) dist/$(GO_AGENT_DIR).new
	@rm -rf dist/$(GO_AGENT_DIR).new/dist
	@rm -rf dist/$(GO_AGENT_DIR)
	@mv dist/$(GO_AGENT_DIR).new dist/$(GO_AGENT_DIR)
	@echo "      done..."

clean:
	@rm -rf dist
	@$(MAKE) -C $(GO_AGENT_DIR) --no-print-directory clean
