#!/usr/bin/env python3
"""PTY tests for the progress renderer (tests/ui_probe).

The probe never touches the network or credentials.  These tests verify that
retry status is rewritten in place, that success clears stale status, that
lines respect the real terminal width, that non-TTY output is line-based, and
that an interrupted spinner restores the terminal.

Usage: python3 tests/test_ui_pty.py [path/to/ui_probe]
"""
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./tests/ui_probe")
FAILED = []
PASSED = [0]
SPINNER = re.compile("[\u2800-\u28ff]")
SEGMENT = re.compile(rb"\r\x1b\[K([^\r\n]*)")


def check(cond, label, detail=""):
    if cond:
        PASSED[0] += 1
    else:
        FAILED.append(label)
        print("FAIL: %s%s" % (label, (": " + detail) if detail else ""))


class Probe:
    def __init__(self, args, cols=100, rows=24):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ["TERM"] = "xterm-256color"
            os.environ["NO_COLOR"] = "1"
            os.execv(BIN, [BIN] + args)
            os._exit(127)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
        self.out = bytearray()
        self.status = None

    def pump(self, seconds=1.0, until=None):
        deadline = time.time() + seconds
        needle = until.encode() if isinstance(until, str) else until
        while time.time() < deadline:
            self.reap()
            if self.status is not None:
                break
            ready, _, _ = select.select([self.fd], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(self.fd, 65536)
                except OSError:
                    self.reap()
                    break
                if not chunk:
                    self.reap()
                    break
                self.out += chunk
            if needle and needle in self.out:
                break
        self.reap()
        return self

    def reap(self):
        if self.status is not None:
            return
        pid, status = os.waitpid(self.pid, os.WNOHANG)
        if pid == self.pid:
            self.status = os.waitstatus_to_exitcode(status)

    def drain(self):
        """Read bytes still buffered in the PTY after the child has exited."""
        while True:
            ready, _, _ = select.select([self.fd], [], [], 0.02)
            if not ready:
                return
            try:
                chunk = os.read(self.fd, 65536)
            except OSError:
                return
            if not chunk:
                return
            self.out += chunk

    def wait_exit(self, timeout=4.0):
        deadline = time.time() + timeout
        while time.time() < deadline and self.status is None:
            self.pump(0.05)
        self.drain()
        return self.status

    def signal(self, sig):
        os.kill(self.pid, sig)

    @property
    def text(self):
        return self.out.decode("utf-8", "replace")

    def finish(self):
        if self.status is None:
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


def segments(raw):
    return [m.group(1).decode("utf-8", "replace") for m in SEGMENT.finditer(raw)]


def final_line(text):
    """The last permanently printed line (after the final erase-line)."""
    return re.split(r"\x1b\[K", text)[-1].replace("\r", "").strip()


def check_width(raw, cols, label):
    bad = [s for s in segments(raw) if len(s) > max(1, cols - 1)]
    check(not bad, label, repr(bad[:3]))


def check_frames_stopped(raw, label):
    tail = re.split(rb"\x1b\[K", raw)[-1].decode("utf-8", "replace")
    check(not SPINNER.search(tail), label, repr(tail[-120:]))


def retry_statuses(raw):
    """Ordered, de-duplicated retry suffixes rendered on the live line."""
    out = []
    for seg in segments(raw):
        m = re.search(r"retrying in (\d+)s \(attempt (\d+)\)", seg)
        if m and m.group(0) not in out:
            out.append(m.group(0))
    return out


def test_success_no_retry(cols):
    s = Probe(["--final", "Cloud Shell ready"], cols=cols)
    s.wait_exit()
    raw = bytes(s.out)
    text = s.text
    final = final_line(text)
    check(s.status == 0, "success exit code (%d cols)" % cols, str(s.status))
    check("retrying" not in text, "no retry text on direct success (%d cols)" % cols,
          repr(text))
    check(raw.count(b"\n") == 1, "one permanent line on success (%d cols)" % cols,
          repr(text[-200:]))
    check(final.startswith("✓ Cloud Shell ready"),
          "one final success line (%d cols)" % cols, repr(final))
    check(text.count("Cloud Shell ready") == 1,
          "no duplicated success line (%d cols)" % cols, repr(final))
    check(SPINNER.search("".join(segments(raw))) is not None,
          "spinner animated (%d cols)" % cols)
    check_frames_stopped(raw, "spinner stops after success (%d cols)" % cols)
    check_width(raw, cols, "progress respects terminal width (%d cols)" % cols)
    s.finish()


def test_in_place_retries(cols):
    s = Probe(["--retries", "3", "--final", "Cloud Shell ready"], cols=cols)
    s.wait_exit()
    raw = bytes(s.out)
    text = s.text
    final = final_line(text)
    check(s.status == 0, "retry success exit code (%d cols)" % cols, str(s.status))
    check(raw.count(b"\n") == 1, "all retries share one line (%d cols)" % cols,
          "newlines=%d: %r" % (raw.count(b"\n"), text[-300:]))
    statuses = retry_statuses(raw)
    if cols >= 60:
        check(statuses == ["retrying in 1s (attempt 2)",
                           "retrying in 2s (attempt 3)",
                           "retrying in 3s (attempt 4)"],
              "retry counter advances without duplicates (%d cols)" % cols,
              repr(statuses))
        check("attempt 1" not in text, "attempt counter never resets (%d cols)" % cols,
              repr(statuses))
    else:
        check(len(segments(raw)) > 3 and segments(raw)[-2].endswith("…"),
              "narrow retry line truncated with ellipsis (%d cols)" % cols,
              repr(segments(raw)[-2:]))
    check(final.startswith("✓ Cloud Shell ready") and "retrying" not in final,
          "success clears stale retry status (%d cols)" % cols, repr(final))
    check(text.count("✓") == 1, "one check mark (%d cols)" % cols, repr(final))
    check_frames_stopped(raw, "spinner stops after retry success (%d cols)" % cols)
    check_width(raw, cols, "retry line respects width (%d cols)" % cols)
    s.finish()


def test_static_step():
    s = Probe(["--static", "--retries", "2"], cols=40)
    s.wait_exit()
    raw = bytes(s.out)
    text = s.text
    check(s.status == 0, "static step exit code", str(s.status))
    check(SPINNER.search(text) is None, "static step has no spinner", repr(text))
    check(raw.count(b"\r\x1b[K") >= 3, "static status rewritten in place",
          repr(text[-300:]))
    check("Cloud Shell session established" in text,
          "static step prints final result", repr(text[-200:]))
    final = final_line(text)
    check("retrying" not in final and "Checking SSH connectivity" not in final,
          "static line cleared before success", repr(final))
    check_width(raw, 40, "static line respects narrow width")


def test_failure_clears():
    s = Probe(["--retries", "1", "--fail"], cols=60)
    s.wait_exit()
    raw = bytes(s.out)
    text = s.text
    check(s.status == 1, "failure exit code", str(s.status))
    check("✓" not in text, "no success mark on failure", repr(text[-200:]))
    after = re.split(r"\x1b\[K", text)[-1]
    check("retrying" not in after and "Starting Cloud Shell" not in after,
          "failure clears the progress line", repr(after))
    check_frames_stopped(raw, "spinner stops after failure")


def test_signal_restore():
    s = Probe(["--signal"], cols=60)
    s.pump(0.5)
    check(SPINNER.search(s.text) is not None, "spinner running before interrupt",
          repr(s.text[-120:]))
    s.signal(signal.SIGINT)
    s.wait_exit(3)
    check(s.status in (-signal.SIGINT, 130), "interrupt terminates the process",
          str(s.status))
    check("\x1b[?25h" in s.text, "cursor restored on interrupt", repr(s.text[-120:]))
    check("\r\x1b[K" in s.text, "progress line cleared on interrupt",
          repr(s.text[-120:]))
    check_frames_stopped(bytes(s.out), "no spinner after interrupt")
    s.finish()


def test_non_tty():
    p = subprocess.run([BIN, "--retries", "2", "--final", "Cloud Shell ready"],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    err = p.stderr.decode("utf-8", "replace")
    check(p.returncode == 0, "non-TTY exit code", str(p.returncode))
    check("\r" not in err and "\x1b" not in err,
          "non-TTY output has no control sequences", repr(err))
    check(err.count("Starting Cloud Shell") == 1,
          "non-TTY label printed once", repr(err))
    check(err.count("retrying in") == 2,
          "non-TTY retry messages are plain lines", repr(err))
    check("Cloud Shell ready" in err and "retrying" not in err.splitlines()[-1],
          "non-TTY success is the last line", repr(err[-160:]))


def main():
    if not os.path.isfile(BIN):
        print("missing binary: " + BIN)
        return 1
    for cols in (24, 40, 100):
        test_success_no_retry(cols)
        test_in_place_retries(cols)
    test_static_step()
    test_failure_clears()
    test_signal_restore()
    test_non_tty()
    print("%d checks, %d failures" % (PASSED[0], len(FAILED)))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
