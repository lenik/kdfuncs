#ifndef VAULT_H
#define VAULT_H

#include "charset.h"
#include "kdf.h"

#include <stddef.h>

#define VAULT_MAX_PROFILES 64
#define VAULT_PROFILE_NAME_MAX 64
#define VAULT_PASSWORD_MAX 512
#define VAULT_HINT_MAX 256
#define VAULT_DEFAULT_PROFILE "default"
#define VAULT_DEFAULT_LENGTH 12
#define VAULT_FORMAT_VERSION 3

typedef struct {
    char name[VAULT_PROFILE_NAME_MAX];
    charset_id charset;
    int strategy;
    kdf_type type;
    unsigned length;
    int include_year;  /* append @YYYY to salt */
    int include_month; /* append @MM, or @YYYYMM if include_year too */
    int kdf_version;   /* derivation version */
    char hint[VAULT_HINT_MAX]; /* optional master-password reminder (plaintext) */
    unsigned char nonce[12];
    unsigned char tag[16];
    unsigned char *ct;
    size_t ct_len;
} vault_profile;

typedef struct {
    char user[128];
    unsigned char wrap_salt[16];
    int has_passphrase;
    unsigned char verifier_nonce[12];
    unsigned char verifier_ct[32];
    size_t verifier_ct_len;
    unsigned char verifier_tag[16];
    char active_profile[VAULT_PROFILE_NAME_MAX];
    char hint[VAULT_HINT_MAX]; /* optional passphrase reminder (plaintext) */
    vault_profile profiles[VAULT_MAX_PROFILES];
    size_t nprofiles;
    unsigned char loaded[32]; /* digest of the file as loaded or last saved */
    int has_loaded;
} vault;

typedef struct {
    charset_id charset;
    int strategy;
    kdf_type type;
    unsigned length;
    int include_year;
    int include_month;
    int kdf_version;
} profile_settings;

void profile_settings_defaults(profile_settings *s);

void vault_init_defaults(vault *v);

int vault_dir(const char *user, char *buf, size_t buflen);
int vault_path(const char *user, char *buf, size_t buflen);

int vault_load(const char *user, vault *v);
/*
 * Save atomically under a lock, keeping the previous file as vault.bak.
 * Fails if another process changed the vault since it was loaded.
 */
int vault_save(vault *v);
void vault_free(vault *v);

int vault_wrap_key(const vault *v, const char *passphrase, unsigned char key[32]);

/*
 * Turn a passphrase into a session credential holding the derived vault key.
 * Vault functions accept this credential wherever they take a passphrase.
 */
int vault_make_credential(const vault *v, const char *passphrase, char *out, size_t out_cap);
int vault_is_credential(const char *s);
int vault_register_credential(const char *salt_hex, const char *key_hex, char *out,
                              size_t out_cap);
int vault_split_credential(const char *cred, char salt_hex[33], char key_hex[65]);
void vault_forget_keys(void);

/* Check charset, strategy, and length together. */
int profile_settings_check(const profile_settings *s, char *err, size_t err_len);
int vault_set_passphrase(vault *v, const char *old_pass, const char *new_pass);
int vault_check_passphrase(const vault *v, const char *passphrase);

/*
 * Initialize a new user's vault: set the passphrase and create the "default"
 * profile whose master password is the passphrase. Does not save.
 */
int vault_create_user(vault *v, const char *passphrase, const char *hint);

/* Delete a user's vault file and directory. */
int vault_delete_user(const char *user);

/* Return 1 if USER is usable as a vault directory name. */
int vault_valid_user(const char *user);

/* Store a single-line reminder text (NULL or "" clears). */
void vault_set_hint(char *dst, const char *hint);

/* Copy settings out of a profile. */
void profile_settings_from(profile_settings *s, const vault_profile *p);

int vault_find_profile(const vault *v, const char *name);
vault_profile *vault_get_profile(vault *v, const char *name);
const vault_profile *vault_get_profile_const(const vault *v, const char *name);

/* Create profile; fails if name exists. */
int vault_add_profile(vault *v, const char *passphrase, const char *name,
                      const profile_settings *settings, const char *password);

/* Update settings and/or password on an existing profile. password may be NULL. */
int vault_update_profile(vault *v, const char *passphrase, const char *name,
                         const profile_settings *settings, const char *password);

int vault_remove_profile(vault *v, const char *name);
int vault_get_profile_password(const vault *v, const char *passphrase, const char *name, char *out,
                               size_t out_cap);

/* Path to ~/.config/kdp (parent of per-user dirs). */
int vault_root_dir(char *buf, size_t buflen);

/*
 * Call cb(user, arg) for each subdirectory of ~/.config/kdp.
 * Returns 0, or -1 if root missing/unreadable (still OK if ENOENT → 0).
 */
int vault_foreach_user(int (*cb)(const char *user, void *arg), void *arg);

#endif /* VAULT_H */
