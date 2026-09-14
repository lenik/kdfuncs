#ifndef SESSION_H
#define SESSION_H

#include <time.h>

typedef struct {
    char user[128];
    char passphrase[512];
    time_t expire; /* 0 = no expiry */
} kdp_session;

/* Path helpers; create dirs as needed. Return 0 on success. */
int session_dir(char *buf, size_t buflen);
int session_path(char *buf, size_t buflen);

/* Load session; returns 0 if valid (not expired), -1 if missing/expired/error. */
int session_load(kdp_session *sess);

/* Save session (0600). */
int session_save(const kdp_session *sess);

/* Remove session file. */
int session_clear(void);

/* Parse duration like 30s, 5m, 2h, 1d, or plain seconds. Returns -1 on error. */
int parse_duration(const char *s, time_t *out_seconds);

/* Parse absolute expire time (unix @N, ISO-ish YYYY-MM-DD[ HH:MM[:SS]]). */
int parse_expire_date(const char *s, time_t *out);

#endif /* SESSION_H */
