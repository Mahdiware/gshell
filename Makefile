.DEFAULT_GOAL := all

# Toolchain
CC         ?= cc
PKG_CONFIG ?= pkg-config
INSTALL    ?= install

# -Woverlength-strings is disabled: the generated completion scripts are
# intentionally stored as large string literals.
CFLAGS   ?= -Wall -Wextra -Wpedantic -Wno-overlength-strings -Wno-deprecated-declarations
CPPFLAGS ?=
LDFLAGS  ?=
LDLIBS   ?=

REQUIRED_CFLAGS := -std=c11 -D_GNU_SOURCE
DEPFLAGS        := -MMD -MP

# Detect Termux
TERMUX := $(shell if [ -n "$$TERMUX_VERSION" ] || { \
	[ -n "$$PREFIX" ] && \
	printf '%s\n' "$$PREFIX" | grep -q '/com\.termux/files/usr$$'; \
}; then echo 1; fi)

# Installation paths
PREFIX ?= $(if $(filter 1,$(TERMUX)),$(shell printf '%s' "$$PREFIX"),/opt/gshell)

ifeq ($(TERMUX),1)
    BINDIR  ?= $(PREFIX)/bin
    SYMLINK ?= $(BINDIR)/gshell
else
    BINDIR  ?= $(PREFIX)
    SYMLINK ?= /usr/local/bin/gshell
endif

DESTDIR ?=

SUDO ?= $(shell \
	test -w "$(BINDIR)" || \
	test -w "$(dir $(BINDIR))" || \
	printf '%s' sudo)

# Dependencies
PKG_PACKAGES := libcurl openssl libssh2

PKG_CFLAGS := $(shell $(PKG_CONFIG) --cflags $(PKG_PACKAGES) 2>/dev/null)
PKG_LIBS   := $(shell $(PKG_CONFIG) --libs $(PKG_PACKAGES) 2>/dev/null)

PROJECT_CPPFLAGS := -Iinclude -I. $(PKG_CFLAGS)
PROJECT_LDLIBS   := $(PKG_LIBS) -lpthread -lm -lz

# Build configuration
BUILD ?= release

BUILD_DIR := build/$(BUILD)
OBJ_DIR   := $(BUILD_DIR)/obj
BIN       := $(BUILD_DIR)/gshell

ifeq ($(BUILD),release)
    BUILD_CFLAGS := -O2 -DNDEBUG
else ifeq ($(BUILD),debug)
    BUILD_CFLAGS := -O0 -g3 -DDEBUG
else ifeq ($(BUILD),test)
    BUILD_CFLAGS := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
    BUILD_LDFLAGS := -fsanitize=address,undefined
else
    $(error Invalid BUILD='$(BUILD)'. Use BUILD=release, BUILD=debug or BUILD=test)
endif

# Discover source files automatically
SRC := $(shell find src -type f -name '*.c' -print | sort)

LIB_SRC := $(filter-out src/main.c,$(SRC))

OBJ     := $(patsubst %.c,$(OBJ_DIR)/%.o,$(SRC))
LIB_OBJ := $(patsubst %.c,$(OBJ_DIR)/%.o,$(LIB_SRC))

TEST_SRC := $(wildcard tests/*.c)
TEST_OBJ := $(patsubst %.c,$(OBJ_DIR)/%.o,$(TEST_SRC))
TEST_BIN := $(BUILD_DIR)/test_auth_accounts
# The test suite replaces the HTTP transport at link time, so no network or
# Google credentials are needed.  Production binaries keep the real transport.
TEST_WRAP := -Wl,--wrap=gs_http_request \
             -Wl,--wrap=gs_http_request_with_options \
             -Wl,--wrap=rename -Wl,--wrap=unlinkat \
             -Wl,--wrap=connect_cloud_shell -Wl,--wrap=ssh_interactive_ex \
             -Wl,--wrap=ssh_interactive_command \
             -Wl,--wrap=ssh_run_command -Wl,--wrap=cmd_cp -Wl,--wrap=cmd_forward \
             -Wl,--wrap=ssh_capture

# SSH linker wrappers
SSH_WRAPS := \
	clock_gettime \
	poll \
	__poll_chk \
	libssh2_channel_open_ex \
	libssh2_session_block_directions \
	libssh2_session_last_errno \
	libssh2_session_last_error \
	libssh2_channel_process_startup \
	libssh2_channel_free \
	libssh2_channel_read_ex \
	libssh2_channel_eof \
	libssh2_channel_get_exit_status \
	libssh2_session_disconnect_ex \
	libssh2_session_free

comma := ,
SSH_WRAP_FLAGS := $(foreach symbol,$(SSH_WRAPS),-Wl$(comma)--wrap=$(symbol))

# Generate and include dependencies
ALL_OBJ := $(OBJ) $(TEST_OBJ)
DEPS    := $(ALL_OBJ:.o=.d)

-include $(DEPS)

.PHONY: all release debug clean install install-user uninstall test test-run

# Build
all: $(BIN)

release:
	$(MAKE) BUILD=release all

debug:
	$(MAKE) BUILD=debug all

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(REQUIRED_CFLAGS) $(BUILD_CFLAGS) $(CFLAGS) \
		$(CPPFLAGS) $(PROJECT_CPPFLAGS) $(DEPFLAGS) \
		-MF $(@:.o=.d) \
		-c -o $@ $<

$(BIN): $(OBJ)
	@mkdir -p $(@D)
	$(CC) $(BUILD_CFLAGS) $(CFLAGS) $(LDFLAGS) $(BUILD_LDFLAGS) \
		-o $@ $(OBJ) $(LDLIBS) $(PROJECT_LDLIBS)
	@echo "Build successful: $@"

# Unit tests: instrumented with ASan/UBSan and a linked HTTP stub.
$(TEST_BIN): $(LIB_OBJ) $(TEST_OBJ)
	@mkdir -p $(@D)
	$(CC) $(BUILD_CFLAGS) $(CFLAGS) $(LDFLAGS) $(BUILD_LDFLAGS) \
		-o $@ $(LIB_OBJ) $(TEST_OBJ) $(LDLIBS) $(PROJECT_LDLIBS) $(TEST_WRAP)
	@echo "Test build successful: $@"

test:
	$(MAKE) BUILD=test test-run

# LD_PRELOAD from the host must not shadow the ASan runtime.
test-run: $(TEST_BIN)
	LD_PRELOAD= ./$(TEST_BIN)

# Install system-wide
install: $(BIN)
	@test -x "$(BIN)" || { \
		echo "gshell build failed; refusing to install" >&2; \
		exit 1; \
	}

	./$(BIN) --version >/dev/null

	@echo "Platform: $(if $(filter 1,$(TERMUX)),Termux,Linux)"
	@echo "Install directory: $(DESTDIR)$(BINDIR)"

	@if [ -n "$(SUDO)" ] && ! command -v $(SUDO) >/dev/null 2>&1; then \
		echo "Cannot write to $(BINDIR) and sudo is unavailable." >&2; \
		echo "Use 'make install-user' instead." >&2; \
		exit 1; \
	fi

	$(SUDO) $(INSTALL) -d -m 0755 "$(DESTDIR)$(BINDIR)"

	$(SUDO) $(INSTALL) -m 0755 "$(BIN)" \
		"$(DESTDIR)$(BINDIR)/.gshell.new"

	$(SUDO) sh -c 'test -x "$(DESTDIR)$(BINDIR)/.gshell.new" && \
		"$(DESTDIR)$(BINDIR)/.gshell.new" --version >/dev/null && \
		mv -f "$(DESTDIR)$(BINDIR)/.gshell.new" \
		"$(DESTDIR)$(BINDIR)/gshell"'

	@if [ "$(abspath $(DESTDIR)$(SYMLINK))" != \
		"$(abspath $(DESTDIR)$(BINDIR)/gshell)" ]; then \
		$(SUDO) $(INSTALL) -d -m 0755 "$(DESTDIR)$(dir $(SYMLINK))" && \
		$(SUDO) ln -sfn "$(DESTDIR)$(BINDIR)/gshell" \
			"$(DESTDIR)$(SYMLINK)"; \
	fi

	@echo "Installed successfully."
	@echo "Executable: $(DESTDIR)$(BINDIR)/gshell"

# Install for the current user
install-user: $(BIN)
	$(INSTALL) -d -m 0755 "$(HOME)/.local/bin"
	$(INSTALL) -m 0755 "$(BIN)" "$(HOME)/.local/bin/gshell"
	@echo "Installed: $(HOME)/.local/bin/gshell"
	@echo "Ensure ~/.local/bin is in your PATH."

# Remove installed executable
uninstall:
	@if [ "$(abspath $(DESTDIR)$(SYMLINK))" != \
		"$(abspath $(DESTDIR)$(BINDIR)/gshell)" ]; then \
		if [ -L "$(DESTDIR)$(SYMLINK)" ] && \
			[ "$$(readlink "$(DESTDIR)$(SYMLINK)")" = \
			"$(DESTDIR)$(BINDIR)/gshell" ]; then \
			$(SUDO) rm -f "$(DESTDIR)$(SYMLINK)"; \
		fi; \
	fi

	$(SUDO) rm -f "$(DESTDIR)$(BINDIR)/gshell"
	$(SUDO) rm -f "$(DESTDIR)$(BINDIR)/.gshell.new"

	@echo "Removed gshell executable. Configuration and credentials were preserved."

# Remove build artifacts
clean:
	rm -rf build
	@echo "Removed all generated build artifacts."