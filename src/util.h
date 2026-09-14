#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>

/* Prompt on tty / read line from stdin. Returns 0 on success. */
int read_secret(const char *prompt, char *buf, size_t buflen);

/* Default USER from session, else $USER / getlogin. */
int default_user(char *buf, size_t buflen);

/* Copy text to X11/Wayland clipboard (0) or primary selection (1). */
int copy_to_clipboard(const char *text, int primary);

#endif
