PLUGIN := agent_openmalleable.so
SRCS   := pl_main.go pl_packer.go pl_utils.go pl_sideloading.go
EXTRA  := config.yaml ax_config.axs
OBJ_DIRS := objects_openmalleablehttp objects_openmalleablesmb objects_openmalleabletcp objects_openmalleabledns objects_openmalleableudc2 \
            objects_openmalleablehttp_gpa objects_openmalleablesmb_gpa objects_openmalleabletcp_gpa objects_openmalleabledns_gpa objects_openmalleableudc2_gpa

.PHONY: all clean agent agent-gpa
all: dist/$(PLUGIN) $(addprefix dist/,$(EXTRA)) agent

dist:
	@mkdir -p dist

dist/$(PLUGIN): $(SRCS) | dist
	@echo "    * Building $(PLUGIN) plugin"
	@GOWORK=off GOEXPERIMENT=jsonv2,greenteagc go build -buildmode=plugin -ldflags="-s -w" -o $@ $(SRCS)
	@echo "      done..."

dist/%: % | dist
	@cp $< $@

agent: | dist
	@echo "    * Building agent"
	@$(MAKE) -C src_beacon --no-print-directory
	@$(MAKE) -C src_beacon --no-print-directory VARIANT_SUFFIX=_gpa EXTRA_CXXFLAGS=-DAPI_RESOLUTION_GETPROCADDRESS
	@for d in $(OBJ_DIRS); do \
		if [ -d src_beacon/$$d ]; then \
			cp -a src_beacon/$$d dist/$$d.new && rm -rf dist/$$d && mv dist/$$d.new dist/$$d; \
		fi; \
	done
	@echo "      done..."

clean:
	@rm -rf dist
	@$(MAKE) -C src_beacon --no-print-directory clean
	@$(MAKE) -C src_beacon --no-print-directory clean VARIANT_SUFFIX=_gpa
