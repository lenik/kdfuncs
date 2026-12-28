#ifndef SESSION_H
#define SESSION_H

#include <time.h>

#define SESSION_DEFAULT_TIMEOUT (8 * 3600)
#define SESSION_MAX_SALTS 256

typedef struct {
    char user[128];
    char passphrase[512]; /* passphrase, or the vault credential once saved */
    time_t expire; /* 0 = no expiry */
} kdp_session;

/* Default expiry for a new session (KDP_TIMEOUT or 8h; 0 disables). */
time_t session_default_expire(void);

/* Path helpers; create dirs as needed. Return 0 on success. */
int session_dir(char *buf, size_t buflen);
int session_path(char *buf, size_t buflen);

/* Load session; returns 0 if valid (not expired), -1 if missing/expired/error. */
int session_load(kdp_session *sess);

/* Save session (0600). Only the derived vault key is written. */
int session_save(const kdp_session *sess);

/* Remove session file. */
int session_clear(void);

/*
 * In-memory per-user passphrase memory for interactive tools. When enabled,
 * every saved session is remembered for the lifetime of the process.
 * session_clear() forgets everything.
 */
void session_memory_enable(void);
int session_memory_get(const char *user, kdp_session *sess);
void session_memory_forget(const char *user);
int session_memory_count(void);
const char *session_memory_user(int i);

/* Append one salt to USER's list if missing. */
int session_add_salt(const char *user, const char *salt);

/* Forget one salt for USER. */
int session_remove_salt(const char *user, const char *salt);

/* Remove salt lists and any old cached passwords under the session directory. */
int session_clear_passwords(void);

/*
 * Per-user salt list under $XDG_RUNTIME_DIR/kdp/salts/<user> (one salt per line).
 */
int session_load_salts(const char *user, char (*salts)[256], int max_salts, int *out_n);
int session_save_salts(const char *user, char (*salts)[256], int nsalts);

/* Enable background helpers (session expiry, clipboard clearing). */
void session_enable_helpers(void);
int session_helpers_enabled(void);

/* Run the detached session-expiry watcher. */
int session_watch_expiry(void);

/* Start `kdp ARG` detached in the background, passing DATA on its stdin. */
int spawn_helper(const char *arg, const char *data);

/* Parse duration like 30s, 5m, 2h, 1d, or plain seconds. Returns -1 on error. */
int parse_duration(const char *s, time_t *out_seconds);

/* Parse absolute expire time (unix @N, ISO-ish YYYY-MM-DD[ HH:MM[:SS]]). */
int parse_expire_date(const char *s, time_t *out);

#endif /* SESSION_H */
