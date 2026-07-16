ALL_SOURCES := $(filter-out \
                 beacon/config.cpp \
                 beacon/ConnectorOpenMalleableHTTP.cpp \
                 beacon/ConnectorOpenMalleableSMB.cpp \
                 beacon/ConnectorOpenMalleableTCP.cpp \
                 beacon/ConnectorOpenMalleableDNS.cpp \
                 beacon/ConnectorUDC2.cpp, \
                 $(wildcard beacon/*.cpp))

CXX_X64 := x86_64-w64-mingw32-g++
CXX_X86 := i686-w64-mingw32-g++
CC_X64  := x86_64-w64-mingw32-gcc
CC_X86  := i686-w64-mingw32-gcc
ASM_SYNTAX := -masm=intel

BEACON_DIR := beacon
FILES_DIR := files
OPENMALLEABLE_DIR := openmalleable
TINYRSA_DIR := third_party/TinyRSA
PICOC_DIR := picoc
VARIANT_SUFFIX ?=
EXTRA_CXXFLAGS ?=

OMA_HTTP_DIST_DIR := objects_openmalleablehttp$(VARIANT_SUFFIX)
OMA_SMB_DIST_DIR  := objects_openmalleablesmb$(VARIANT_SUFFIX)
OMA_TCP_DIST_DIR  := objects_openmalleabletcp$(VARIANT_SUFFIX)
OMA_DNS_DIST_DIR  := objects_openmalleabledns$(VARIANT_SUFFIX)
OMA_UDC2_DIST_DIR := objects_openmalleableudc2$(VARIANT_SUFFIX)
DIST_DIRS := $(OMA_HTTP_DIST_DIR) $(OMA_SMB_DIST_DIR) $(OMA_TCP_DIST_DIR) $(OMA_DNS_DIST_DIR) $(OMA_UDC2_DIST_DIR)

HEADERS := $(wildcard $(BEACON_DIR)/*.h) $(wildcard $(OPENMALLEABLE_DIR)/*.h)
PICOC_HEADERS := $(wildcard $(PICOC_DIR)/*.h)

PICOC_CORE_OBJECT_NAMES := picoc_clibrary picoc_debug picoc_expression picoc_heap picoc_include \
                           picoc_lex picoc_parse picoc_platform picoc_table picoc_type picoc_variable
PICOC_CSTDLIB_OBJECT_NAMES := picoc_cstdlib_ctype picoc_cstdlib_errno picoc_cstdlib_math \
                              picoc_cstdlib_stdbool picoc_cstdlib_stdio picoc_cstdlib_stdlib \
                              picoc_cstdlib_string picoc_cstdlib_time
PICOC_PLATFORM_OBJECT_NAMES := picoc_platform_library_msvc picoc_platform_platform_msvc
PICOC_OBJECT_NAMES := $(PICOC_CORE_OBJECT_NAMES) $(PICOC_CSTDLIB_OBJECT_NAMES) $(PICOC_PLATFORM_OBJECT_NAMES)

OMA_HTTP_OBJECTS_X64 := $(patsubst beacon/%.cpp, $(OMA_HTTP_DIST_DIR)/%.x64.o, $(ALL_SOURCES))
OMA_HTTP_OBJECTS_X86 := $(patsubst beacon/%.cpp, $(OMA_HTTP_DIST_DIR)/%.x86.o, $(ALL_SOURCES))
OMA_SMB_OBJECTS_X64  := $(patsubst beacon/%.cpp, $(OMA_SMB_DIST_DIR)/%.x64.o, $(ALL_SOURCES))
OMA_SMB_OBJECTS_X86  := $(patsubst beacon/%.cpp, $(OMA_SMB_DIST_DIR)/%.x86.o, $(ALL_SOURCES))
OMA_TCP_OBJECTS_X64  := $(patsubst beacon/%.cpp, $(OMA_TCP_DIST_DIR)/%.x64.o, $(ALL_SOURCES))
OMA_TCP_OBJECTS_X86  := $(patsubst beacon/%.cpp, $(OMA_TCP_DIST_DIR)/%.x86.o, $(ALL_SOURCES))
OMA_DNS_OBJECTS_X64  := $(patsubst beacon/%.cpp, $(OMA_DNS_DIST_DIR)/%.x64.o, $(ALL_SOURCES))
OMA_DNS_OBJECTS_X86  := $(patsubst beacon/%.cpp, $(OMA_DNS_DIST_DIR)/%.x86.o, $(ALL_SOURCES))
OMA_UDC2_OBJECTS_X64 := $(patsubst beacon/%.cpp, $(OMA_UDC2_DIST_DIR)/%.x64.o, $(ALL_SOURCES))
OMA_UDC2_OBJECTS_X86 := $(patsubst beacon/%.cpp, $(OMA_UDC2_DIST_DIR)/%.x86.o, $(ALL_SOURCES))
OMA_HTTP_PICOC_OBJECTS_X64 := $(addprefix $(OMA_HTTP_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x64.o))
OMA_HTTP_PICOC_OBJECTS_X86 := $(addprefix $(OMA_HTTP_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x86.o))
OMA_SMB_PICOC_OBJECTS_X64  := $(addprefix $(OMA_SMB_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x64.o))
OMA_SMB_PICOC_OBJECTS_X86  := $(addprefix $(OMA_SMB_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x86.o))
OMA_TCP_PICOC_OBJECTS_X64  := $(addprefix $(OMA_TCP_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x64.o))
OMA_TCP_PICOC_OBJECTS_X86  := $(addprefix $(OMA_TCP_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x86.o))
OMA_DNS_PICOC_OBJECTS_X64  := $(addprefix $(OMA_DNS_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x64.o))
OMA_DNS_PICOC_OBJECTS_X86  := $(addprefix $(OMA_DNS_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x86.o))
OMA_UDC2_PICOC_OBJECTS_X64 := $(addprefix $(OMA_UDC2_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x64.o))
OMA_UDC2_PICOC_OBJECTS_X86 := $(addprefix $(OMA_UDC2_DIST_DIR)/,$(PICOC_OBJECT_NAMES:%=%.x86.o))

SECURITY_FLAGS := -fno-stack-protector -fno-strict-overflow -fno-delete-null-pointer-checks -fno-strict-aliasing -fno-builtin
OPTIMIZATION_FLAGS := -fno-exceptions
COMMON_FLAGS := -I $(BEACON_DIR) -I $(OPENMALLEABLE_DIR) -fpermissive -w $(ASM_SYNTAX) -fPIC \
                $(SECURITY_FLAGS) $(OPTIMIZATION_FLAGS) $(EXTRA_CXXFLAGS)
PICOC_CFLAGS := -I $(PICOC_DIR) -I $(PICOC_DIR)/platform -I $(PICOC_DIR)/cstdlib \
                -w $(ASM_SYNTAX) -fPIC $(SECURITY_FLAGS) $(EXTRA_CXXFLAGS) \
                -DWIN32 -D_WIN32_WINNT=0x0600 -DPICOC_AGENT_CAPTURE
MINIZ_TRIM_FLAGS := -DMINIZ_NO_STDIO -DMINIZ_NO_ARCHIVE_APIS -DMINIZ_NO_ARCHIVE_WRITING_APIS -DMINIZ_NO_TIME -DMINIZ_NO_ASSERT

.PHONY: all clean x64 x86

NPROC := $(shell nproc)
ifeq ($(MAKELEVEL), 0)
    MAKEFLAGS += -j$(NPROC) --no-print-directory
endif

OMA_HTTP_EXTRA_OBJS_X64 := $(OMA_HTTP_DIST_DIR)/ConnectorOpenMalleableHTTP.x64.o \
                           $(OMA_HTTP_DIST_DIR)/TinyRSA.x64.o \
                           $(OMA_HTTP_DIST_DIR)/openmalleable.x64.o \
                           $(OMA_HTTP_DIST_DIR)/main_service.x64.o \
                           $(OMA_HTTP_DIST_DIR)/main_dll.x64.o \
                           $(OMA_HTTP_DIST_DIR)/main_shellcode.x64.o
OMA_HTTP_EXTRA_OBJS_X86 := $(OMA_HTTP_DIST_DIR)/ConnectorOpenMalleableHTTP.x86.o \
                           $(OMA_HTTP_DIST_DIR)/TinyRSA.x86.o \
                           $(OMA_HTTP_DIST_DIR)/openmalleable.x86.o \
                           $(OMA_HTTP_DIST_DIR)/main_service.x86.o \
                           $(OMA_HTTP_DIST_DIR)/main_dll.x86.o \
                           $(OMA_HTTP_DIST_DIR)/main_shellcode.x86.o
OMA_SMB_EXTRA_OBJS_X64 := $(OMA_SMB_DIST_DIR)/ConnectorOpenMalleableSMB.x64.o \
                          $(OMA_SMB_DIST_DIR)/TinyRSA.x64.o \
                          $(OMA_SMB_DIST_DIR)/main_service.x64.o \
                          $(OMA_SMB_DIST_DIR)/main_dll.x64.o \
                          $(OMA_SMB_DIST_DIR)/main_shellcode.x64.o
OMA_SMB_EXTRA_OBJS_X86 := $(OMA_SMB_DIST_DIR)/ConnectorOpenMalleableSMB.x86.o \
                          $(OMA_SMB_DIST_DIR)/TinyRSA.x86.o \
                          $(OMA_SMB_DIST_DIR)/main_service.x86.o \
                          $(OMA_SMB_DIST_DIR)/main_dll.x86.o \
                          $(OMA_SMB_DIST_DIR)/main_shellcode.x86.o
OMA_TCP_EXTRA_OBJS_X64 := $(OMA_TCP_DIST_DIR)/ConnectorOpenMalleableTCP.x64.o \
                          $(OMA_TCP_DIST_DIR)/TinyRSA.x64.o \
                          $(OMA_TCP_DIST_DIR)/main_service.x64.o \
                          $(OMA_TCP_DIST_DIR)/main_dll.x64.o \
                          $(OMA_TCP_DIST_DIR)/main_shellcode.x64.o
OMA_TCP_EXTRA_OBJS_X86 := $(OMA_TCP_DIST_DIR)/ConnectorOpenMalleableTCP.x86.o \
                          $(OMA_TCP_DIST_DIR)/TinyRSA.x86.o \
                          $(OMA_TCP_DIST_DIR)/main_service.x86.o \
                          $(OMA_TCP_DIST_DIR)/main_dll.x86.o \
                          $(OMA_TCP_DIST_DIR)/main_shellcode.x86.o
OMA_DNS_EXTRA_OBJS_X64 := $(OMA_DNS_DIST_DIR)/ConnectorOpenMalleableDNS.x64.o \
                          $(OMA_DNS_DIST_DIR)/DnsCodec.x64.o \
                          $(OMA_DNS_DIST_DIR)/TinyRSA.x64.o \
                          $(OMA_DNS_DIST_DIR)/main_service.x64.o \
                          $(OMA_DNS_DIST_DIR)/main_dll.x64.o \
                          $(OMA_DNS_DIST_DIR)/main_shellcode.x64.o
OMA_DNS_EXTRA_OBJS_X86 := $(OMA_DNS_DIST_DIR)/ConnectorOpenMalleableDNS.x86.o \
                          $(OMA_DNS_DIST_DIR)/DnsCodec.x86.o \
                          $(OMA_DNS_DIST_DIR)/TinyRSA.x86.o \
                          $(OMA_DNS_DIST_DIR)/main_service.x86.o \
                          $(OMA_DNS_DIST_DIR)/main_dll.x86.o \
                          $(OMA_DNS_DIST_DIR)/main_shellcode.x86.o
OMA_UDC2_EXTRA_OBJS_X64 := $(OMA_UDC2_DIST_DIR)/ConnectorUDC2.x64.o \
                           $(OMA_UDC2_DIST_DIR)/TinyRSA.x64.o \
                           $(OMA_UDC2_DIST_DIR)/main_service.x64.o \
                           $(OMA_UDC2_DIST_DIR)/main_dll.x64.o \
                           $(OMA_UDC2_DIST_DIR)/main_shellcode.x64.o
OMA_UDC2_EXTRA_OBJS_X86 := $(OMA_UDC2_DIST_DIR)/ConnectorUDC2.x86.o \
                           $(OMA_UDC2_DIST_DIR)/TinyRSA.x86.o \
                           $(OMA_UDC2_DIST_DIR)/main_service.x86.o \
                           $(OMA_UDC2_DIST_DIR)/main_dll.x86.o \
                           $(OMA_UDC2_DIST_DIR)/main_shellcode.x86.o

AUX := $(OMA_HTTP_DIST_DIR)/config.cpp $(OMA_HTTP_DIST_DIR)/stub.x64.bin $(OMA_HTTP_DIST_DIR)/stub.x86.bin \
       $(OMA_SMB_DIST_DIR)/config.cpp  $(OMA_SMB_DIST_DIR)/stub.x64.bin  $(OMA_SMB_DIST_DIR)/stub.x86.bin \
       $(OMA_TCP_DIST_DIR)/config.cpp  $(OMA_TCP_DIST_DIR)/stub.x64.bin  $(OMA_TCP_DIST_DIR)/stub.x86.bin \
       $(OMA_DNS_DIST_DIR)/config.cpp  $(OMA_DNS_DIST_DIR)/stub.x64.bin  $(OMA_DNS_DIST_DIR)/stub.x86.bin \
       $(OMA_UDC2_DIST_DIR)/config.cpp $(OMA_UDC2_DIST_DIR)/stub.x64.bin $(OMA_UDC2_DIST_DIR)/stub.x86.bin

all: x64 x86 $(AUX)

x64: $(OMA_HTTP_OBJECTS_X64) $(OMA_HTTP_PICOC_OBJECTS_X64) $(OMA_HTTP_EXTRA_OBJS_X64) $(OMA_SMB_OBJECTS_X64) $(OMA_SMB_PICOC_OBJECTS_X64) $(OMA_SMB_EXTRA_OBJS_X64) $(OMA_TCP_OBJECTS_X64) $(OMA_TCP_PICOC_OBJECTS_X64) $(OMA_TCP_EXTRA_OBJS_X64) $(OMA_DNS_OBJECTS_X64) $(OMA_DNS_PICOC_OBJECTS_X64) $(OMA_DNS_EXTRA_OBJS_X64) $(OMA_UDC2_OBJECTS_X64) $(OMA_UDC2_PICOC_OBJECTS_X64) $(OMA_UDC2_EXTRA_OBJS_X64)

x86: $(OMA_HTTP_OBJECTS_X86) $(OMA_HTTP_PICOC_OBJECTS_X86) $(OMA_HTTP_EXTRA_OBJS_X86) $(OMA_SMB_OBJECTS_X86) $(OMA_SMB_PICOC_OBJECTS_X86) $(OMA_SMB_EXTRA_OBJS_X86) $(OMA_TCP_OBJECTS_X86) $(OMA_TCP_PICOC_OBJECTS_X86) $(OMA_TCP_EXTRA_OBJS_X86) $(OMA_DNS_OBJECTS_X86) $(OMA_DNS_PICOC_OBJECTS_X86) $(OMA_DNS_EXTRA_OBJS_X86) $(OMA_UDC2_OBJECTS_X86) $(OMA_UDC2_PICOC_OBJECTS_X86) $(OMA_UDC2_EXTRA_OBJS_X86)

$(DIST_DIRS):
	@mkdir -p $@

# ---- copied auxiliary files ----
$(OMA_HTTP_DIST_DIR)/config.cpp: $(FILES_DIR)/config.tpl | $(OMA_HTTP_DIST_DIR)
	@cp $< $@
$(OMA_SMB_DIST_DIR)/config.cpp:  $(FILES_DIR)/config.tpl | $(OMA_SMB_DIST_DIR)
	@cp $< $@
$(OMA_TCP_DIST_DIR)/config.cpp:  $(FILES_DIR)/config.tpl | $(OMA_TCP_DIST_DIR)
	@cp $< $@
$(OMA_DNS_DIST_DIR)/config.cpp:  $(FILES_DIR)/config.tpl | $(OMA_DNS_DIST_DIR)
	@cp $< $@
$(OMA_UDC2_DIST_DIR)/config.cpp: $(FILES_DIR)/config.tpl | $(OMA_UDC2_DIST_DIR)
	@cp $< $@
$(OMA_HTTP_DIST_DIR)/stub.%.bin: $(FILES_DIR)/stub.%.bin | $(OMA_HTTP_DIST_DIR)
	@cp $< $@
$(OMA_SMB_DIST_DIR)/stub.%.bin:  $(FILES_DIR)/stub.%.bin | $(OMA_SMB_DIST_DIR)
	@cp $< $@
$(OMA_TCP_DIST_DIR)/stub.%.bin:  $(FILES_DIR)/stub.%.bin | $(OMA_TCP_DIST_DIR)
	@cp $< $@
$(OMA_DNS_DIST_DIR)/stub.%.bin:  $(FILES_DIR)/stub.%.bin | $(OMA_DNS_DIST_DIR)
	@cp $< $@
$(OMA_UDC2_DIST_DIR)/stub.%.bin: $(FILES_DIR)/stub.%.bin | $(OMA_UDC2_DIST_DIR)
	@cp $< $@

# ---- main.cpp rules ----
define MAIN_RULES
$(1)/main_service.x64.o: $(BEACON_DIR)/main.cpp $(HEADERS) | $(1)
	@$$(CXX_X64) -c $$(COMMON_FLAGS) -D $(2) -D BUILD_SVC -c $$< -o $$@
$(1)/main_dll.x64.o: $(BEACON_DIR)/main.cpp $(HEADERS) | $(1)
	@$$(CXX_X64) -c $$(COMMON_FLAGS) -D_WIN32_WINNT=0x0600 -D $(2) -D BUILD_DLL -c $$< -o $$@
$(1)/main_shellcode.x64.o: $(BEACON_DIR)/main.cpp $(HEADERS) | $(1)
	@$$(CXX_X64) -c $$(COMMON_FLAGS) -D $(2) -D BUILD_SHELLCODE -c $$< -o $$@
$(1)/main_service.x86.o: $(BEACON_DIR)/main.cpp $(HEADERS) | $(1)
	@$$(CXX_X86) -c $$(COMMON_FLAGS) -D $(2) -D BUILD_SVC -c $$< -o $$@
$(1)/main_dll.x86.o: $(BEACON_DIR)/main.cpp $(HEADERS) | $(1)
	@$$(CXX_X86) -c $$(COMMON_FLAGS) -D_WIN32_WINNT=0x0600 -D $(2) -D BUILD_DLL -c $$< -o $$@
$(1)/main_shellcode.x86.o: $(BEACON_DIR)/main.cpp $(HEADERS) | $(1)
	@$$(CXX_X86) -c $$(COMMON_FLAGS) -D $(2) -D BUILD_SHELLCODE -c $$< -o $$@
endef

$(eval $(call MAIN_RULES,$(OMA_HTTP_DIST_DIR),BEACON_OPENMALLEABLEHTTP))
$(eval $(call MAIN_RULES,$(OMA_SMB_DIST_DIR),BEACON_OPENMALLEABLESMB))
$(eval $(call MAIN_RULES,$(OMA_TCP_DIST_DIR),BEACON_OPENMALLEABLETCP))
$(eval $(call MAIN_RULES,$(OMA_DNS_DIST_DIR),BEACON_OPENMALLEABLEDNS))
$(eval $(call MAIN_RULES,$(OMA_UDC2_DIST_DIR),BEACON_OPENMALLEABLEUDC2))

# ---- embedded PicoC C sources ----
define PICOC_RULES
$(1)/picoc_%.x64.o: $(PICOC_DIR)/%.c $(PICOC_HEADERS) | $(1)
	@$$(CC_X64) $$(PICOC_CFLAGS) -D $(2) -c $$< -o $$@
$(1)/picoc_%.x86.o: $(PICOC_DIR)/%.c $(PICOC_HEADERS) | $(1)
	@$$(CC_X86) $$(PICOC_CFLAGS) -D $(2) -c $$< -o $$@
$(1)/picoc_cstdlib_%.x64.o: $(PICOC_DIR)/cstdlib/%.c $(PICOC_HEADERS) | $(1)
	@$$(CC_X64) $$(PICOC_CFLAGS) -D $(2) -c $$< -o $$@
$(1)/picoc_cstdlib_%.x86.o: $(PICOC_DIR)/cstdlib/%.c $(PICOC_HEADERS) | $(1)
	@$$(CC_X86) $$(PICOC_CFLAGS) -D $(2) -c $$< -o $$@
$(1)/picoc_platform_%.x64.o: $(PICOC_DIR)/platform/%.c $(PICOC_HEADERS) | $(1)
	@$$(CC_X64) $$(PICOC_CFLAGS) -D $(2) -c $$< -o $$@
$(1)/picoc_platform_%.x86.o: $(PICOC_DIR)/platform/%.c $(PICOC_HEADERS) | $(1)
	@$$(CC_X86) $$(PICOC_CFLAGS) -D $(2) -c $$< -o $$@
endef

$(eval $(call PICOC_RULES,$(OMA_HTTP_DIST_DIR),BEACON_OPENMALLEABLEHTTP))
$(eval $(call PICOC_RULES,$(OMA_SMB_DIST_DIR),BEACON_OPENMALLEABLESMB))
$(eval $(call PICOC_RULES,$(OMA_TCP_DIST_DIR),BEACON_OPENMALLEABLETCP))
$(eval $(call PICOC_RULES,$(OMA_DNS_DIST_DIR),BEACON_OPENMALLEABLEDNS))
$(eval $(call PICOC_RULES,$(OMA_UDC2_DIST_DIR),BEACON_OPENMALLEABLEUDC2))

# ---- per-variant pattern rules ----
$(OMA_HTTP_DIST_DIR)/%.x64.o: beacon/%.cpp $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@
$(OMA_HTTP_DIST_DIR)/%.x86.o: beacon/%.cpp $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@

$(OMA_SMB_DIST_DIR)/%.x64.o: beacon/%.cpp $(HEADERS) | $(OMA_SMB_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB -c $< -o $@
$(OMA_SMB_DIST_DIR)/%.x86.o: beacon/%.cpp $(HEADERS) | $(OMA_SMB_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB -c $< -o $@

$(OMA_TCP_DIST_DIR)/%.x64.o: beacon/%.cpp $(HEADERS) | $(OMA_TCP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP -c $< -o $@
$(OMA_TCP_DIST_DIR)/%.x86.o: beacon/%.cpp $(HEADERS) | $(OMA_TCP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP -c $< -o $@

$(OMA_DNS_DIST_DIR)/%.x64.o: beacon/%.cpp $(HEADERS) | $(OMA_DNS_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS -c $< -o $@
$(OMA_DNS_DIST_DIR)/%.x86.o: beacon/%.cpp $(HEADERS) | $(OMA_DNS_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS -c $< -o $@

$(OMA_UDC2_DIST_DIR)/%.x64.o: beacon/%.cpp $(HEADERS) | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 -c $< -o $@
$(OMA_UDC2_DIST_DIR)/%.x86.o: beacon/%.cpp $(HEADERS) | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 -c $< -o $@

# ---- miniz override ----
$(OMA_HTTP_DIST_DIR)/miniz.x64.o: beacon/miniz.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_HTTP_DIST_DIR)/miniz.x86.o: beacon/miniz.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_SMB_DIST_DIR)/miniz.x64.o: beacon/miniz.cpp | $(OMA_SMB_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_SMB_DIST_DIR)/miniz.x86.o: beacon/miniz.cpp | $(OMA_SMB_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_TCP_DIST_DIR)/miniz.x64.o: beacon/miniz.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_TCP_DIST_DIR)/miniz.x86.o: beacon/miniz.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_DNS_DIST_DIR)/miniz.x64.o: beacon/miniz.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_DNS_DIST_DIR)/miniz.x86.o: beacon/miniz.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_UDC2_DIST_DIR)/miniz.x64.o: beacon/miniz.cpp | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 $(MINIZ_TRIM_FLAGS) -c $< -o $@
$(OMA_UDC2_DIST_DIR)/miniz.x86.o: beacon/miniz.cpp | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 $(MINIZ_TRIM_FLAGS) -c $< -o $@

# ---- Connector + TinyRSA + openmalleable.c ----
$(OMA_HTTP_DIST_DIR)/ConnectorOpenMalleableHTTP.x64.o: $(BEACON_DIR)/ConnectorOpenMalleableHTTP.cpp $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@
$(OMA_HTTP_DIST_DIR)/ConnectorOpenMalleableHTTP.x86.o: $(BEACON_DIR)/ConnectorOpenMalleableHTTP.cpp $(HEADERS) | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@

$(OMA_SMB_DIST_DIR)/ConnectorOpenMalleableSMB.x64.o: $(BEACON_DIR)/ConnectorOpenMalleableSMB.cpp $(HEADERS) | $(OMA_SMB_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB -c $< -o $@
$(OMA_SMB_DIST_DIR)/ConnectorOpenMalleableSMB.x86.o: $(BEACON_DIR)/ConnectorOpenMalleableSMB.cpp $(HEADERS) | $(OMA_SMB_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB -c $< -o $@

$(OMA_TCP_DIST_DIR)/ConnectorOpenMalleableTCP.x64.o: $(BEACON_DIR)/ConnectorOpenMalleableTCP.cpp $(HEADERS) | $(OMA_TCP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP -c $< -o $@
$(OMA_TCP_DIST_DIR)/ConnectorOpenMalleableTCP.x86.o: $(BEACON_DIR)/ConnectorOpenMalleableTCP.cpp $(HEADERS) | $(OMA_TCP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP -c $< -o $@

$(OMA_DNS_DIST_DIR)/ConnectorOpenMalleableDNS.x64.o: $(BEACON_DIR)/ConnectorOpenMalleableDNS.cpp $(HEADERS) | $(OMA_DNS_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS -c $< -o $@
$(OMA_DNS_DIST_DIR)/ConnectorOpenMalleableDNS.x86.o: $(BEACON_DIR)/ConnectorOpenMalleableDNS.cpp $(HEADERS) | $(OMA_DNS_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS -c $< -o $@

$(OMA_UDC2_DIST_DIR)/ConnectorUDC2.x64.o: $(BEACON_DIR)/ConnectorUDC2.cpp $(HEADERS) | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 -c $< -o $@
$(OMA_UDC2_DIST_DIR)/ConnectorUDC2.x86.o: $(BEACON_DIR)/ConnectorUDC2.cpp $(HEADERS) | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 -c $< -o $@

$(OMA_HTTP_DIST_DIR)/TinyRSA.x64.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@
$(OMA_HTTP_DIST_DIR)/TinyRSA.x86.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_HTTP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@
$(OMA_SMB_DIST_DIR)/TinyRSA.x64.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_SMB_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB -c $< -o $@
$(OMA_SMB_DIST_DIR)/TinyRSA.x86.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_SMB_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLESMB -c $< -o $@
$(OMA_TCP_DIST_DIR)/TinyRSA.x64.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP -c $< -o $@
$(OMA_TCP_DIST_DIR)/TinyRSA.x86.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_TCP_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLETCP -c $< -o $@
$(OMA_DNS_DIST_DIR)/TinyRSA.x64.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS -c $< -o $@
$(OMA_DNS_DIST_DIR)/TinyRSA.x86.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_DNS_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEDNS -c $< -o $@
$(OMA_UDC2_DIST_DIR)/TinyRSA.x64.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 -c $< -o $@
$(OMA_UDC2_DIST_DIR)/TinyRSA.x86.o: $(TINYRSA_DIR)/TinyRSA.cpp | $(OMA_UDC2_DIST_DIR)
	@$(CXX_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEUDC2 -c $< -o $@

$(OMA_HTTP_DIST_DIR)/openmalleable.x64.o: $(OPENMALLEABLE_DIR)/openmalleable.c | $(OMA_HTTP_DIST_DIR)
	@$(CC_X64) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@
$(OMA_HTTP_DIST_DIR)/openmalleable.x86.o: $(OPENMALLEABLE_DIR)/openmalleable.c | $(OMA_HTTP_DIST_DIR)
	@$(CC_X86) $(COMMON_FLAGS) -D BEACON_OPENMALLEABLEHTTP -c $< -o $@

clean:
	@rm -rf $(DIST_DIRS)
