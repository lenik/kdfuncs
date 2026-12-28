#ifndef SESSION_H
#define SESSION_H

#include <time.h>

#define SESSION_DEFAULT_TIMEOUT (8 * 3600)
#define SESSION_MAX_SALTS 256

typedef struct {
    char user[128];
    char passphrase[512];
    time_t expire; /* 0 = no expiry */
} kdp_session;

/* Default expiry for a new session (KDP_TIMEOUT or 8h; 0 disables). */
time_t session_default_expire(void);

/* Path helpers; create dirs as needed. Return 0 on success. */
int session_dir(char *buf, size_t buflen);
int session_path(char *buf, size_t buflen);

/* Load session; returns 0 if valid (not expired), -1 if missing/expired/error. */
int session_load(kdp_session *sess);

/* Save session (0600). */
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

/*
 * Save a derived password under $XDG_RUNTIME_DIR/kdp/passwords/<user>/<profile>/<salt>
 * (0600). Salt is sanitized for the filesystem. Returns 0 on success.
 */
int session_save_password(const char *user, const char *profile, const char *salt,
                          const char *text);

/* Append one salt to USER's list if missing. */
int session_add_salt(const char *user, const char *salt);

/* Forget one salt for USER, including saved passwords for it. */
int session_remove_salt(const char *user, const char *salt);

/* Remove saved passwords under the session directory. */
int session_clear_passwords(void);

/*
 * Per-user salt list under $XDG_RUNTIME_DIR/kdp/salts/<user> (one salt per line).
 * If no list exists yet, it is seeded from passwords/<user>/.
 */
int session_load_salts(const char *user, char (*salts)[256], int max_salts, int *out_n);
int session_save_salts(const char *user, char (*salts)[256], int nsalts);

/* Parse duration like 30s, 5m, 2h, 1d, or plain seconds. Returns -1 on error. */
int parse_duration(const char *s, time_t *out_seconds);

/* Parse absolute expire time (unix @N, ISO-ish YYYY-MM-DD[ HH:MM[:SS]]). */
int parse_expire_date(const char *s, time_t *out);

#endif /* SESSION_H */
