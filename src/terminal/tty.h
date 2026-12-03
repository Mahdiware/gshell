#ifndef GS_TTY_H
#define GS_TTY_H

#include "gshell.h"
#include <termios.h>

/* Return 1 if fd is a terminal. */
int tty_isatty(int fd);
/* Get terminal dimensions; returns 0 on success. */
int tty_size(int fd, int *cols, int *rows);
/* Enable raw mode; saves the old state into *old. Returns 0 on success. */
int tty_make_raw(int fd, struct termios *old);
int tty_restore(int fd, const struct termios *old);

#endif /* GS_TTY_H */
