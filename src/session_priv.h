#ifndef SESSION_PRIV_H
#define SESSION_PRIV_H

#include <stdio.h>

/* Create a new file readable only by the owner. */
FILE *session_open_private(const char *path);

#endif
