#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>

/* Prompt on tty / read line from stdin. Returns 0 on success. */
int read_secret(const char *prompt, char *buf, size_t buflen);

/* Prompt for a new secret; on a terminal ask twice and require a match. */
int read_new_secret(const char *prompt, char *buf, size_t buflen);

/* Read one line from a file descriptor given as text. */
int read_secret_fd(const char *fd_text, char *buf, size_t buflen);

/* Ask a yes/no question on the terminal. Returns 1 for yes. */
int confirm(const char *question);

/* Default USER from session, else $USER / getlogin. */
int default_user(char *buf, size_t buflen);

/* Copy text to X11/Wayland clipboard (0) or primary selection (1). */
int copy_to_clipboard(const char *text, int primary);

#define CLIPBOARD_DEFAULT_TIMEOUT 30

/* Clear the clipboard after KDP_CLIPBOARD_TIMEOUT if it still holds TEXT. */
void schedule_clipboard_clear(const char *text, int primary);

/* Run the detached clipboard-clearing helper. */
int clipboard_clear_helper(void);

#endif
