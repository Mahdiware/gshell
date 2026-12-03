#include "tty.h"

#include <sys/ioctl.h>
#include <unistd.h>

int tty_isatty(int fd) { return isatty(fd) ? 1 : 0; }

int tty_size(int fd, int *cols, int *rows)
{
    struct winsize ws;
    if (ioctl(fd, TIOCGWINSZ, &ws) != 0 || ws.ws_col == 0 || ws.ws_row == 0) return -1;
    *cols = ws.ws_col;
    *rows = ws.ws_row;
    return 0;
}

int tty_make_raw(int fd, struct termios *old)
{
    if (tcgetattr(fd, old) != 0) return -1;
    struct termios raw = *old;
    raw.c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    raw.c_oflag &= ~(OPOST);
    raw.c_cflag &= ~(CSIZE | PARENB);
    raw.c_cflag |= CS8;
    raw.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSAFLUSH, &raw) != 0) return -1;
    return 0;
}

int tty_restore(int fd, const struct termios *old)
{
    return tcsetattr(fd, TCSAFLUSH, old);
}
