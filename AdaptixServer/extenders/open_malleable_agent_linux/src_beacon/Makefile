CXX := g++
CC  := gcc

BEACON_DIR := beacon
OPENMALLEABLE_DIR := openmalleable
TINYAES_DIR := third_party/tiny-AES-c
TINYRSA_DIR := third_party/TinyRSA

OMA_HTTP_DIST_DIR := objects_openmalleablehttp
OMA_TCP_DIST_DIR  := objects_openmalleabletcp
OMA_DNS_DIST_DIR  := objects_openmalleabledns

HEADERS := $(wildcard $(BEACON_DIR)/*.h) $(wildcard $(OPENMALLEABLE_DIR)/*.h)

SECURITY_FLAGS := -fno-stack-protector -fno-strict-overflow -fno-delete-null-pointer-checks \
                  -fno-strict-aliasing -fno-builtin
MINIZ_TRIM_FLAGS := -DMINIZ_NO_STDIO -DMINIZ_NO_ARCHIVE_APIS -DMINIZ_NO_ARCHIVE_WRITING_APIS \
                    -DMINIZ_NO_TIME -DMINIZ_NO_ASSERT

COMMON_CXXFLAGS := -std=c++17 -Os -s -fno-rtti -w -fpermissive -fno-ident \
                   -I $(BEACON_DIR) -I $(OPENMALLEABLE_DIR) $(SECURITY_FLAGS) $(MINIZ_TRIM_FLAGS)
COMMON_CFLAGS   := -Os -s -w -fno-ident -I $(BEACON_DIR) -I $(OPENMALLEABLE_DIR) $(SECURITY_FLAGS) $(MINIZ_TRIM_FLAGS)

LDFLAGS := -lcurl -lgmp -lgmpxx -lpthread

# Common C++ sources (order matters for linking, not compilation)
COMMON_CXX_SRCS := \
	$(BEACON_DIR)/utils.cpp \
	$(BEACON_DIR)/Packer.cpp \
	$(BEACON_DIR)/Encoders.cpp \
	$(BEACON_DIR)/WaitMask.cpp \
	$(BEACON_DIR)/Agent.cpp \
	$(BEACON_DIR)/AgentConfig.cpp \
	$(BEACON_DIR)/AgentInfo.cpp \
	$(BEACON_DIR)/Commander.cpp \
	$(BEACON_DIR)/Downloader.cpp \
	$(BEACON_DIR)/JobsController.cpp \
	$(BEACON_DIR)/MemorySaver.cpp \
	$(BEACON_DIR)/Proxyfire.cpp \
	$(BEACON_DIR)/Pivotter.cpp \
	$(BEACON_DIR)/MainAgent.cpp \
	$(BEACON_DIR)/main.cpp \
	$(BEACON_DIR)/DnsCodec.cpp \
	$(BEACON_DIR)/miniz.cpp \
	$(BEACON_DIR)/std.cpp

# Common C sources
COMMON_C_SRCS := \
	$(TINYAES_DIR)/aes.c

# Connector-specific sources
HTTP_CONNECTOR_SRCS := $(BEACON_DIR)/ConnectorOpenMalleableHTTP.cpp
TCP_CONNECTOR_SRCS  := $(BEACON_DIR)/ConnectorOpenMalleableTCP.cpp
DNS_CONNECTOR_SRCS  := $(BEACON_DIR)/ConnectorOpenMalleableDNS.cpp

# OpenMalleable C source (HTTP only)
OMA_C_SRCS := $(OPENMALLEABLE_DIR)/openmalleable.c

# TinyRSA source
TINYRSA_SRCS := $(TINYRSA_DIR)/TinyRSA.cpp

# Config sources per beacon type
HTTP_CONFIG := $(OMA_HTTP_DIST_DIR)/config.cpp
TCP_CONFIG  := $(OMA_TCP_DIST_DIR)/config.cpp
DNS_CONFIG  := $(OMA_DNS_DIST_DIR)/config.cpp

FILES_DIR := files

# ------ Object file lists per variant ------

# Helper: generate object paths from source paths into a dist dir
obj_from_src = $(patsubst %.cpp,$(1)/%.o,$(notdir $(filter %.cpp,$(2)))) \
               $(patsubst %.c,$(1)/%.o,$(notdir $(filter %.c,$(2))))

HTTP_ALL_SRCS := $(COMMON_CXX_SRCS) $(COMMON_C_SRCS) $(HTTP_CONNECTOR_SRCS) $(OMA_C_SRCS) $(TINYRSA_SRCS)
TCP_ALL_SRCS  := $(COMMON_CXX_SRCS) $(COMMON_C_SRCS) $(TCP_CONNECTOR_SRCS) $(TINYRSA_SRCS)
DNS_ALL_SRCS  := $(COMMON_CXX_SRCS) $(COMMON_C_SRCS) $(DNS_CONNECTOR_SRCS) $(TINYRSA_SRCS)

HTTP_OBJS := $(call obj_from_src,$(OMA_HTTP_DIST_DIR),$(HTTP_ALL_SRCS)) $(OMA_HTTP_DIST_DIR)/config.o
TCP_OBJS  := $(call obj_from_src,$(OMA_TCP_DIST_DIR),$(TCP_ALL_SRCS)) $(OMA_TCP_DIST_DIR)/config.o
DNS_OBJS  := $(call obj_from_src,$(OMA_DNS_DIST_DIR),$(DNS_ALL_SRCS)) $(OMA_DNS_DIST_DIR)/config.o

# ------ Targets ------

.PHONY: all beacon_http beacon_tcp beacon_dns beacon_http_so beacon_tcp_so beacon_dns_so clean

NPROC := $(shell nproc)
ifeq ($(MAKELEVEL), 0)
    MAKEFLAGS += -j$(NPROC) --no-print-directory
endif

all: beacon_http beacon_tcp beacon_dns

beacon_http: $(OMA_HTTP_DIST_DIR)/beacon_http
beacon_tcp:  $(OMA_TCP_DIST_DIR)/beacon_tcp
beacon_dns:  $(OMA_DNS_DIST_DIR)/beacon_dns

beacon_http_so: $(OMA_HTTP_DIST_DIR)/beacon_http.so
beacon_tcp_so:  $(OMA_TCP_DIST_DIR)/beacon_tcp.so
beacon_dns_so:  $(OMA_DNS_DIST_DIR)/beacon_dns.so

# ------ Link executables ------

$(OMA_HTTP_DIST_DIR)/beacon_http: $(HTTP_OBJS)
	@$(CXX) -o $@ $^ $(LDFLAGS)

$(OMA_TCP_DIST_DIR)/beacon_tcp: $(TCP_OBJS)
	@$(CXX) -o $@ $^ $(LDFLAGS)

$(OMA_DNS_DIST_DIR)/beacon_dns: $(DNS_OBJS)
	@$(CXX) -o $@ $^ $(LDFLAGS)

# ------ Link shared libraries ------

HTTP_SO_OBJS := $(patsubst $(OMA_HTTP_DIST_DIR)/%.o,$(OMA_HTTP_DIST_DIR)/%.pic.o,$(HTTP_OBJS))
TCP_SO_OBJS  := $(patsubst $(OMA_TCP_DIST_DIR)/%.o,$(OMA_TCP_DIST_DIR)/%.pic.o,$(TCP_OBJS))
DNS_SO_OBJS  := $(patsubst $(OMA_DNS_DIST_DIR)/%.o,$(OMA_DNS_DIST_DIR)/%.pic.o,$(DNS_OBJS))

$(OMA_HTTP_DIST_DIR)/beacon_http.so: $(HTTP_SO_OBJS)
	@$(CXX) -shared -o $@ $^ $(LDFLAGS)

$(OMA_TCP_DIST_DIR)/beacon_tcp.so: $(TCP_SO_OBJS)
	@$(CXX) -shared -o $@ $^ $(LDFLAGS)

$(OMA_DNS_DIST_DIR)/beacon_dns.so: $(DNS_SO_OBJS)
	@$(CXX) -shared -o $@ $^ $(LDFLAGS)

# ------ Directory creation ------

$(OMA_HTTP_DIST_DIR) $(OMA_TCP_DIST_DIR) $(OMA_DNS_DIST_DIR):
	@mkdir -p $@

# ------ Config stub files ------

$(OMA_HTTP_DIST_DIR)/config.cpp: $(FILES_DIR)/config.tpl | $(OMA_HTTP_DIST_DIR)
	@cp $< $@
$(OMA_TCP_DIST_DIR)/config.cpp: $(FILES_DIR)/config.tpl | $(OMA_TCP_DIST_DIR)
	@cp $< $@
$(OMA_DNS_DIST_DIR)/config.cpp: $(FILES_DIR)/config.tpl | $(OMA_DNS_DIST_DIR)
	@cp $< $@

# ------ HTTP beacon object rules ------

$(OMA_HTTP_DIST_DIR)/%.o: $(BEACON_DIR)/%.cpp $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLEHTTP -c $< -o $@

$(OMA_HTTP_DIST_DIR)/%.pic.o: $(BEACON_DIR)/%.cpp $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLEHTTP -DBUILD_DLL -c $< -o $@

$(OMA_HTTP_DIST_DIR)/openmalleable.o: $(OPENMALLEABLE_DIR)/openmalleable.c $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -DBEACON_OPENMALLEABLEHTTP -c $< -o $@

$(OMA_HTTP_DIST_DIR)/openmalleable.pic.o: $(OPENMALLEABLE_DIR)/openmalleable.c $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -fPIC -DBEACON_OPENMALLEABLEHTTP -DBUILD_DLL -c $< -o $@

$(OMA_HTTP_DIST_DIR)/TinyRSA.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLEHTTP -c $< -o $@

$(OMA_HTTP_DIST_DIR)/TinyRSA.pic.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLEHTTP -DBUILD_DLL -c $< -o $@

$(OMA_HTTP_DIST_DIR)/aes.o: $(TINYAES_DIR)/aes.c | $(OMA_HTTP_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -DBEACON_OPENMALLEABLEHTTP -c $< -o $@

$(OMA_HTTP_DIST_DIR)/aes.pic.o: $(TINYAES_DIR)/aes.c | $(OMA_HTTP_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -fPIC -DBEACON_OPENMALLEABLEHTTP -DBUILD_DLL -c $< -o $@

$(OMA_HTTP_DIST_DIR)/config.o: $(OMA_HTTP_DIST_DIR)/config.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLEHTTP -I $(BEACON_DIR) -c $< -o $@

$(OMA_HTTP_DIST_DIR)/config.pic.o: $(OMA_HTTP_DIST_DIR)/config.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLEHTTP -DBUILD_DLL -I $(BEACON_DIR) -c $< -o $@

# ------ TCP beacon object rules ------

$(OMA_TCP_DIST_DIR)/%.o: $(BEACON_DIR)/%.cpp $(HEADERS) | $(OMA_TCP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLETCP -c $< -o $@

$(OMA_TCP_DIST_DIR)/%.pic.o: $(BEACON_DIR)/%.cpp $(HEADERS) | $(OMA_TCP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLETCP -DBUILD_DLL -c $< -o $@

$(OMA_TCP_DIST_DIR)/TinyRSA.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLETCP -c $< -o $@

$(OMA_TCP_DIST_DIR)/TinyRSA.pic.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLETCP -DBUILD_DLL -c $< -o $@

$(OMA_TCP_DIST_DIR)/aes.o: $(TINYAES_DIR)/aes.c | $(OMA_TCP_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -DBEACON_OPENMALLEABLETCP -c $< -o $@

$(OMA_TCP_DIST_DIR)/aes.pic.o: $(TINYAES_DIR)/aes.c | $(OMA_TCP_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -fPIC -DBEACON_OPENMALLEABLETCP -DBUILD_DLL -c $< -o $@

$(OMA_TCP_DIST_DIR)/config.o: $(OMA_TCP_DIST_DIR)/config.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLETCP -I $(BEACON_DIR) -c $< -o $@

$(OMA_TCP_DIST_DIR)/config.pic.o: $(OMA_TCP_DIST_DIR)/config.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLETCP -DBUILD_DLL -I $(BEACON_DIR) -c $< -o $@

# ------ DNS beacon object rules ------

$(OMA_DNS_DIST_DIR)/%.o: $(BEACON_DIR)/%.cpp $(HEADERS) | $(OMA_DNS_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLEDNS -c $< -o $@

$(OMA_DNS_DIST_DIR)/%.pic.o: $(BEACON_DIR)/%.cpp $(HEADERS) | $(OMA_DNS_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLEDNS -DBUILD_DLL -c $< -o $@

$(OMA_DNS_DIST_DIR)/TinyRSA.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLEDNS -c $< -o $@

$(OMA_DNS_DIST_DIR)/TinyRSA.pic.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLEDNS -DBUILD_DLL -c $< -o $@

$(OMA_DNS_DIST_DIR)/aes.o: $(TINYAES_DIR)/aes.c | $(OMA_DNS_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -DBEACON_OPENMALLEABLEDNS -c $< -o $@

$(OMA_DNS_DIST_DIR)/aes.pic.o: $(TINYAES_DIR)/aes.c | $(OMA_DNS_DIST_DIR)
	@$(CC) $(COMMON_CFLAGS) -fPIC -DBEACON_OPENMALLEABLEDNS -DBUILD_DLL -c $< -o $@

$(OMA_DNS_DIST_DIR)/config.o: $(OMA_DNS_DIST_DIR)/config.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -DBEACON_OPENMALLEABLEDNS -I $(BEACON_DIR) -c $< -o $@

$(OMA_DNS_DIST_DIR)/config.pic.o: $(OMA_DNS_DIST_DIR)/config.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX) $(COMMON_CXXFLAGS) -fPIC -DBEACON_OPENMALLEABLEDNS -DBUILD_DLL -I $(BEACON_DIR) -c $< -o $@

# ------ Clean ------

clean:
	@rm -rf $(OMA_HTTP_DIST_DIR) $(OMA_TCP_DIST_DIR) $(OMA_DNS_DIST_DIR)
