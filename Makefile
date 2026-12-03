# Makefile for the native C implementation of gshell
CC      ?= cc
PKGCSV  ?= pkg-config
PREFIX  ?= /usr/local
DESTDIR ?=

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
	src/session/ssh_client.c \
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
DEPS := $(OBJ:.o=.d) $(TEST_BIN).d

-include $(DEPS)

.PHONY: all debug release clean test install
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

test: CFLAGS += -O0 -g
test: $(BIN) $(TEST_BIN)
	./$(TEST_BIN)
	@if command -v python3 >/dev/null 2>&1; then \
		python3 tests/test_selector_pty.py ./$(BIN); \
	else \
		echo "skip PTY selector tests (python3 not found)"; \
	fi

install: $(BIN)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/gshell

clean:
	rm -f $(OBJ) $(DEPS) $(BIN) $(TEST_BIN)
