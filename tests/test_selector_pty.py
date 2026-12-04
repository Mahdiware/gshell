#!/usr/bin/env python3
"""PTY integration tests for the compiled gshell binary.

These tests drive ./gshell through a real pseudo-terminal (the same way a
user does), so filtering, cursor handling, highlight counts, terminal
restoration and account resolution are checked against actual output rather
than on paper.  A throwaway XDG_CONFIG_HOME is used; no real credentials are
read or modified.

Usage: python3 tests/test_selector_pty.py [path/to/gshell]
"""
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import sys
import tempfile
import termios
import time
import fcntl

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./gshell")
FAILED = []
PASSED = [0]


def check(cond, label, detail=""):
    if cond:
        PASSED[0] += 1
    else:
        FAILED.append(label)
        print("FAIL: %s%s" % (label, (": " + detail) if detail else ""))


class Session:
    def __init__(self, args, env, cols=100, rows=24):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update(env)
            os.environ["TERM"] = "xterm-256color"
            os.execv(BIN, [BIN] + args)
            os._exit(127)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.out = bytearray()
        self.status = None
        self.initial_attrs = termios.tcgetattr(self.fd)

    def send(self, data):
        os.write(self.fd, data.encode() if isinstance(data, str) else data)

    def pump(self, seconds=1.0, until=None):
        deadline = time.time() + seconds
        needle = until.encode() if isinstance(until, str) else until
        while time.time() < deadline:
            self._reap()
            if self.status is not None:
                break
            ready, _, _ = select.select([self.fd], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(self.fd, 65536)
                except OSError:
                    self._reap()
                    break
                if not chunk:
                    self._reap()
                    break
                self.out += chunk
            if needle and needle in self.out:
                break
        self._reap()
        return self

    def _reap(self):
        if self.status is not None:
            return
        pid, status = os.waitpid(self.pid, os.WNOHANG)
        if pid == self.pid:
            self.status = os.waitstatus_to_exitcode(status)

    def exit_code(self):
        self._reap()
        return self.status

    def wait_exit(self, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline and self.exit_code() is None:
            self.pump(0.05)
        return self.exit_code()

    def finish(self):
        if self.exit_code() is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(self.pid, 0)
            except ChildProcessError:
                pass
        try:
            os.close(self.fd)
        except OSError:
            pass

    @property
    def text(self):
        return self.out.decode("utf-8", "replace")


def frames(raw):
    """Split captured output into rendered selector frames.

    Every line the selector draws starts with CR + erase-line; clear lines are
    empty and dropped.  A frame starts at the prompt line.
    """
    lines = []
    for m in re.finditer(rb"\r\x1b\[2K([^\r\n]*)", raw):
        line = m.group(1).decode("utf-8", "replace")
        if line.strip():
            lines.append(line)
    result = []
    for line in lines:
        if line.startswith("? Choose Google account:"):
            result.append([line])
        elif result:
            result[-1].append(line)
    return result


def last_matching(raw, needle):
    out = []
    for frame in frames(raw):
        if any(needle in line for line in frame):
            out.append(frame)
    return out[-1] if out else None


def highlights(frame):
    return [line for line in frame if line.startswith(">")]


def setup_config(accounts, default=None, with_tokens=False):
    root = tempfile.mkdtemp(prefix="gshell-pty-")
    accounts_dir = os.path.join(root, "gshell", "accounts")
    os.makedirs(accounts_dir)
    with open(os.path.join(accounts_dir, "accounts.json"), "w") as f:
        json.dump({"default": default or (accounts[0] if accounts else ""),
                   "accounts": accounts}, f)
    if with_tokens:
        for email in accounts:
            name = ""
            for ch in email:
                name += ch if (ch.isalnum() or ch in "._-") else "%%%02X" % ord(ch)
            with open(os.path.join(accounts_dir, name + ".json"), "w") as f:
                json.dump({"access_token": "fake-" + email, "token_type": "Bearer",
                           "expiry": "2099-01-01T00:00:00Z"}, f)
    return root


ACC = ["saynaa.lang@gmail.com", "mahdiware@gmail.com", "mahdiware@googlemail.com",
       "saynaa.lang@gmail.com"]  # last entry is a duplicate identity


def test_zero_accounts():
    cfg = setup_config([])
    s = Session([], {"XDG_CONFIG_HOME": cfg})
    s.wait_exit(3)
    check(s.exit_code() == 1, "zero accounts exit code", str(s.exit_code()))
    check("No Google accounts found." in s.text and
          "gshell accounts add" in s.text, "zero accounts hint", repr(s.text))
    s.finish()
    shutil.rmtree(cfg)


def test_one_account():
    cfg = setup_config(["only@gmail.com"])
    s = Session([], {"XDG_CONFIG_HOME": cfg})
    s.pump(2)
    check("Choose Google account" not in s.text, "one account auto-select (no selector)",
          repr(s.text))
    check("Not authenticated." in s.text, "one account proceeds to connection",
          repr(s.text))
    s.finish()
    shutil.rmtree(cfg)


def test_interactive():
    cfg = setup_config(ACC, default="saynaa.lang@gmail.com", with_tokens=True)
    env = {"XDG_CONFIG_HOME": cfg}

    # Initial rendering and duplicate collapse.
    s = Session([], env)
    s.pump(0.8)
    f = frames(s.out)
    check(bool(f), "selector rendered")
    if f:
        p = f[-1][0]
        check(p == "? Choose Google account:   [Use arrows to move, type to filter]",
              "empty filter prompt shape", repr(p))
        items = f[-1][1:]
        check(len(items) == 3, "duplicate identity collapsed", repr(items))
        check(len(highlights(f[-1])) == 1, "exactly one highlight (initial)",
              repr(f[-1]))
        check(items[0].startswith("> saynaa.lang@gmail.com (default)"),
              "default first and highlighted", repr(items))
    check("\x1b[?25l" in s.text, "cursor hidden during selector", repr(s.text[:80]))

    # Typing appears before the instructions and filters immediately.
    for ch in "mahdiware":
        s.send(ch)
        s.pump(0.12)
    s.pump(0.3)
    f = last_matching(s.out, "mahdiware  [Use arrows")
    check(f is not None, "typed filter visible in prompt", repr(s.text[-400:]))
    if f:
        items = f[1:]
        check(len(items) == 2 and "saynaa" not in " ".join(items),
              "filter 'mahdiware' excludes non-matching account", repr(items))
        check(len(highlights(f)) == 1, "exactly one highlight (filter)", repr(f))
        check(items[0].startswith("> mahdiware@gmail.com"),
              "highlight moved with filter", repr(items))

    # Backspace refreshes results without Enter.
    for _ in range(9):
        s.send("\x7f")
        s.pump(0.08)
    s.pump(0.3)
    f = last_matching(s.out, "? Choose Google account:   [")
    check(f is not None and len(f) == 4, "backspace restores full list", repr(f))

    # Case-insensitive filtering by prefix/full email.
    for ch in "SAYNAA":
        s.send(ch)
        s.pump(0.08)
    s.pump(0.3)
    f = last_matching(s.out, "SAYNAA  [")
    check(f is not None and len(f) == 2 and
          "saynaa.lang@gmail.com" in f[1] and "mahdiware" not in f[1],
          "case-insensitive 'saynaa' filter", repr(f))
    for _ in range(6):
        s.send("\x7f")
        s.pump(0.08)

    # Up/Down: exactly one highlight at all times.
    s.send("\x1b[B")
    s.pump(0.3)
    f = frames(s.out)[-1]
    check(len(highlights(f)) == 1 and "mahdiware@gmail.com" in highlights(f)[0],
          "down arrow moves single highlight", repr(f))
    s.send("\x1b[A")
    s.pump(0.3)
    f = frames(s.out)[-1]
    check(len(highlights(f)) == 1 and "saynaa.lang@gmail.com" in highlights(f)[0],
          "up arrow moves single highlight", repr(f))

    # No matches: useful message, filter still editable.
    for ch in "zzzz":
        s.send(ch)
        s.pump(0.08)
    s.pump(0.3)
    f = frames(s.out)[-1]
    check(any("No matching accounts" in line for line in f),
          "no-result message shown", repr(f))
    s.send("\r")
    s.pump(0.3)
    check(not any("? Choose Google account: saynaa" in line and "(default)" not in line
                  for line in frames(s.out)[-1]),
          "Enter with no results does not select", repr(frames(s.out)[-1]))
    for _ in range(4):
        s.send("\x7f")
        s.pump(0.08)

    # Enter selects the highlighted account and prints one answer line.
    for ch in "mahdiware":
        s.send(ch)
        s.pump(0.08)
    s.send("\r")
    s.pump(1.5, until="? Choose Google account: mahdiware@gmail.com")
    check("? Choose Google account: mahdiware@gmail.com\n" in s.text,
          "Enter selects highlighted account", repr(s.text[-300:]))
    s.finish()

    # Ctrl+C: clean exit, cursor visible again, terminal settings restored.
    s = Session([], env)
    s.pump(0.6)
    s.send("\x03")
    s.wait_exit(3)
    check(s.exit_code() == 1, "Ctrl+C exit code", str(s.exit_code()))
    check("\x1b[?25h" in s.text, "cursor restored after cancel", repr(s.text[-80:]))
    attrs = termios.tcgetattr(s.fd)
    check(attrs[3] == s.initial_attrs[3], "raw mode restored (lflag)",
          "%x vs %x" % (attrs[3], s.initial_attrs[3]))
    s.finish()
    shutil.rmtree(cfg)


def test_narrow_layout():
    # The account prompt and the chosen email must fit a narrow SSH terminal,
    # and the answer must sit directly above the next status line.
    cfg = setup_config(ACC, default="saynaa.lang@gmail.com", with_tokens=True)
    s = Session([], {"XDG_CONFIG_HOME": cfg}, cols=36)
    s.pump(0.8)
    f = frames(s.out)
    check(bool(f), "narrow selector rendered", repr(s.text[:200]))
    if f:
        check(all(len(line) <= 35 for line in f[-1]),
              "selector lines fit narrow width", repr(f[-1]))
    for ch in "mahdiware":
        s.send(ch)
        s.pump(0.08)
    s.send("\r")
    s.pump(1.0, until="? Choose Google account: mahdiware")
    clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", s.text)
    answers = [line for line in clean.splitlines()
               if line.startswith("? Choose Google account:")]
    check(bool(answers) and answers[-1].startswith("? Choose Google account:") and
          "mahdiware" in answers[-1],
          "narrow selection printed once", repr(answers))
    if answers:
        check(len(answers[-1]) <= 36, "answer fits narrow width", repr(answers[-1]))
    s.finish()
    shutil.rmtree(cfg)


def test_cp():
    # Multiple accounts: cp must show the selector before copying.
    cfg = setup_config(ACC, default="saynaa.lang@gmail.com", with_tokens=True)
    s = Session(["cp", "./project", "remote:~/"], {"XDG_CONFIG_HOME": cfg})
    s.pump(0.8)
    check(any(line.startswith("? Choose Google account:") for line in
              (frames(s.out)[-1] if frames(s.out) else [])),
          "cp with multiple accounts shows selector", repr(s.text[:200]))
    s.send("\x03")
    s.wait_exit(3)
    check(s.exit_code() == 1, "cp cancel exit code", str(s.exit_code()))
    s.finish()

    # Explicit account bypasses the selector.
    s = Session(["-a", "developer", "cp", "./project", "remote:~/"],
                {"XDG_CONFIG_HOME": cfg})
    s.pump(1.5)
    check("Choose Google account" not in s.text,
          "cp -a bypasses selector", repr(s.text[:200]))
    s.finish()

    # Long form and a full email also bypass the selector (download path).
    s = Session(["--account", "developer@gmail.com", "cp", "remote:~/file", "./"],
                {"XDG_CONFIG_HOME": cfg})
    s.pump(1.5)
    check("Choose Google account" not in s.text,
          "cp --account full email bypasses selector (download)", repr(s.text[:200]))
    s.finish()
    shutil.rmtree(cfg)

    # One account: no selector for cp.
    cfg = setup_config(["only@gmail.com"])
    s = Session(["cp", "./project", "remote:~/"], {"XDG_CONFIG_HOME": cfg})
    s.pump(1.5)
    check("Choose Google account" not in s.text, "cp with one account: no selector",
          repr(s.text[:200]))
    s.finish()
    shutil.rmtree(cfg)


def main():
    if not os.path.isfile(BIN):
        print("missing binary: " + BIN)
        return 1
    test_zero_accounts()
    test_one_account()
    test_interactive()
    test_narrow_layout()
    test_cp()
    print("%d checks, %d failures" % (PASSED[0], len(FAILED)))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
