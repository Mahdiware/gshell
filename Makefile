# Makefile for the native C implementation of gshell
# Included .d files define rules before `all`; set the default goal explicitly
# so a plain `make` keeps building the executable after the first build.
.DEFAULT_GOAL := all
CC      ?= cc
PKGCSV  ?= pkg-config
# The default installation is /opt/gshell/gshell with a PATH symlink at
# /usr/local/bin/gshell. Override PREFIX for packaging, or use install-user
# when /opt cannot be written and sudo is unavailable.
PREFIX  ?= /opt/gshell
BINDIR  ?= $(PREFIX)
SYMLINK ?= /usr/local/bin/gshell
DESTDIR ?=
SUDO    ?= $(shell test -w "$(dir $(PREFIX))" || echo sudo)

LIBS_PKG := libcurl openssl libssh2
CFLAGS_PKG := $(shell $(PKGCSV) --cflags $(LIBS_PKG) 2>/dev/null)
LDLIBS_PKG := $(shell $(PKGCSV) --libs $(LIBS_PKG) 2>/dev/null)

CFLAGS      ?= -Wall -Wextra -Wno-deprecated-declarations
# Required by the source; keep them even when CFLAGS is overridden.
REQ_CFLAGS  := -std=c11 -D_GNU_SOURCE
DEPFLAGS    := -MMD -MP
CPPFLAGS    ?=
LDFLAGS     ?=
BASE_INC     := -Iinclude -I.
BASE_LIBS    := -lpthread -lm -lz
LDLIBS      := $(LDLIBS_PKG) $(BASE_LIBS)

SRC := \
	src/main.c \
	src/cli/cli.c \
	src/cli/help.c \
	src/cli/helpers.c \
	src/cli/account_select.c \
	src/cli/cmd_accounts.c \
	src/cli/cmd_auth.c \
	src/cli/cmd_config.c \
	src/cli/cmd_session.c \
	src/cli/cmd_status.c \
	src/cli/cmd_transfer.c \
	src/cli/cmd_complete.c \
	src/cli/config_store.c \
	src/cli/completions_data.c \
	src/cli/completions_variant.c \
	src/auth/oauth.c \
	src/auth/storage.c \
	src/auth/accounts.c \
	src/cloud/cloud.c \
	src/cloud/keys.c \
	src/utils/retry.c \
	src/session/ssh_client.c \
	src/session/keep_alive.c \
	src/session/port_forward.c \
	src/terminal/tty.c \
	src/terminal/ui.c \
	src/terminal/selector.c \
	src/transfer/sftp_client.c \
	src/utils/util.c \
	src/utils/json.c \
	src/utils/crypto.c \
	src/utils/http.c

OBJ := $(SRC:.c=.o)
LIB_OBJ := $(filter-out src/main.o,$(OBJ))
BIN := gshell
TEST_BIN := tests/test_runner
SSH_TEST_BIN := tests/test_ssh_establish
PF_TEST_BIN := tests/test_port_forward
UI_PROBE := tests/ui_probe
DEPS := $(OBJ:.o=.d) $(TEST_BIN).d $(SSH_TEST_BIN).d $(PF_TEST_BIN).d $(UI_PROBE).d

-include $(DEPS)

.PHONY: all debug release clean test install install-user uninstall
all: release

release: CFLAGS += -O2
release: $(BIN)

debug: CFLAGS += -g -O0 -DDEBUG
debug: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(BASE_INC) $(CFLAGS_PKG) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

%.o: %.c
	$(CC) $(REQ_CFLAGS) $(CFLAGS) $(DEPFLAGS) $(CPPFLAGS) $(BASE_INC) $(CFLAGS_PKG) -c -o $@ $<

$(TEST_BIN): tests/test_runner.c $(LIB_OBJ)
	$(CC) $(REQ_CFLAGS) $(CFLAGS) $(DEPFLAGS) $(CPPFLAGS) $(BASE_INC) $(CFLAGS_PKG) $(LDFLAGS) -o $@ tests/test_runner.c $(LIB_OBJ) $(LDLIBS)

# Link-time fakes let the SSH establishment tests drive the real ssh_client.c
# code with scripted EAGAIN, a fake monotonic clock and no network.
# libssh2_channel_open_session(), channel_exec() and session_disconnect() are
# header macros, so the underlying functions are the ones to wrap.
SSH_WRAPS := clock_gettime poll __poll_chk libssh2_channel_open_ex \
             libssh2_session_block_directions \
             libssh2_session_last_errno libssh2_session_last_error \
             libssh2_channel_process_startup libssh2_channel_free \
             libssh2_channel_read_ex libssh2_channel_eof \
             libssh2_channel_get_exit_status libssh2_session_disconnect_ex \
             libssh2_session_free
comma := ,
SSH_WRAP_FLAGS := $(foreach s,$(SSH_WRAPS),-Wl$(comma)--wrap=$(s))

$(SSH_TEST_BIN): tests/test_ssh_establish.c $(LIB_OBJ)
	$(CC) $(REQ_CFLAGS) $(CFLAGS) $(DEPFLAGS) $(CPPFLAGS) $(BASE_INC) $(CFLAGS_PKG) $(LDFLAGS) $(SSH_WRAP_FLAGS) -o $@ tests/test_ssh_establish.c $(LIB_OBJ) $(LDLIBS)

$(PF_TEST_BIN): tests/test_port_forward.c $(LIB_OBJ)
	$(CC) $(REQ_CFLAGS) $(CFLAGS) $(DEPFLAGS) $(CPPFLAGS) $(BASE_INC) $(CFLAGS_PKG) $(LDFLAGS) -o $@ tests/test_port_forward.c $(LIB_OBJ) $(LDLIBS)

$(UI_PROBE): tests/ui_probe.c $(LIB_OBJ)
	$(CC) $(REQ_CFLAGS) $(CFLAGS) $(DEPFLAGS) $(CPPFLAGS) $(BASE_INC) $(CFLAGS_PKG) $(LDFLAGS) -o $@ tests/ui_probe.c $(LIB_OBJ) $(LDLIBS)

test: CFLAGS += -O0 -g
test: $(BIN) $(TEST_BIN) $(SSH_TEST_BIN) $(PF_TEST_BIN) $(UI_PROBE)
	./$(TEST_BIN)
	./$(SSH_TEST_BIN)
	./$(PF_TEST_BIN)
	@if command -v python3 >/dev/null 2>&1; then \
		python3 tests/test_selector_pty.py ./$(BIN); \
		python3 tests/test_ui_pty.py ./$(UI_PROBE); \
	else \
		echo "skip PTY tests (python3 not found)"; \
	fi

install: $(BIN)
	@test -x ./$(BIN) || { echo "gshell build failed; refusing to install" >&2; exit 1; }
	./$(BIN) --version >/dev/null
	@if [ -n "$(SUDO)" ] && ! command -v $(SUDO) >/dev/null 2>&1; then \
		echo "Cannot write $(dir $(PREFIX)) and sudo is unavailable; use 'make install-user' instead." >&2; exit 1; \
	fi
	$(SUDO) install -d -m 0755 $(DESTDIR)$(BINDIR)
	$(SUDO) install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/.gshell.new
	$(SUDO) sh -c 'test -x "$(DESTDIR)$(BINDIR)/.gshell.new" && \
		"$(DESTDIR)$(BINDIR)/.gshell.new" --version >/dev/null && \
		mv -f "$(DESTDIR)$(BINDIR)/.gshell.new" "$(DESTDIR)$(BINDIR)/gshell"'
	$(SUDO) ln -sfn $(DESTDIR)$(BINDIR)/gshell $(DESTDIR)$(SYMLINK)
	@echo "Installed $(DESTDIR)$(BINDIR)/gshell and $(DESTDIR)$(SYMLINK)"
	@echo "Configuration and credentials remain in \$$XDG_CONFIG_HOME/gshell (or ~/.config/gshell)."

# Safe alternative when /opt is not writable and sudo cannot be used.
install-user: $(BIN)
	install -d -m 0755 $(HOME)/.local/bin
	install -m 0755 $(BIN) $(HOME)/.local/bin/gshell
	@echo "Installed $(HOME)/.local/bin/gshell; add $(HOME)/.local/bin to PATH."

uninstall:
	@if [ -L "$(DESTDIR)$(SYMLINK)" ] && \
		[ "$$(readlink "$(DESTDIR)$(SYMLINK)")" = "$(DESTDIR)$(BINDIR)/gshell" ]; then \
		$(SUDO) rm -f "$(DESTDIR)$(SYMLINK)"; \
	fi
	$(SUDO) rm -f $(DESTDIR)$(BINDIR)/gshell $(DESTDIR)$(BINDIR)/.gshell.new
	@echo "Removed the gshell executable; user configuration was preserved."

clean:
	rm -f $(OBJ) $(DEPS) $(BIN) $(TEST_BIN) $(SSH_TEST_BIN) $(PF_TEST_BIN) $(UI_PROBE)
