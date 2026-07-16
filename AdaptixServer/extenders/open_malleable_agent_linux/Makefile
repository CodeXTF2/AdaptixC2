PLUGIN := agent_openmalleable_linux.so
SRCS   := pl_main.go pl_packer.go pl_utils.go
EXTRA  := config.yaml ax_config.axs
OBJ_DIRS := objects_openmalleablehttp objects_openmalleabletcp objects_openmalleabledns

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
	@echo "    * Building Linux agent objects"
	@$(MAKE) -C src_beacon --no-print-directory
	@for d in $(OBJ_DIRS); do \
		if [ -d src_beacon/$$d ]; then \
			cp -a src_beacon/$$d dist/$$d.new && rm -rf dist/$$d && mv dist/$$d.new dist/$$d; \
		fi; \
	done
	@echo "      done..."

clean:
	@rm -rf dist
	@$(MAKE) -C src_beacon --no-print-directory clean
