/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef AUTH_H
#define AUTH_H

#include "session.h"
#include "vault.h"

#define AUTH_MAX_PASSPHRASES 64

/* Accumulate -P/--passphrase values (empty string allowed). */
int auth_add_passphrase(const char *passphrase);
int auth_passphrase_count(void);
const char *auth_passphrase_at(int i);

/*
 * Find a working passphrase for USER without changing the saved session:
 * remembered passphrase, current session, then candidates.
 * Returns 0 on success, -1 if none match.
 */
int auth_find(const char *user, kdp_session *sess);

/* Like auth_find, but search every vault user for a matching candidate. */
int auth_find_any(const char *passphrase, kdp_session *sess);

/*
 * Try remembered or candidate passphrases against USER. On match, fill and
 * save session. Returns 0 on success, -1 if none match.
 */
int auth_try_unlock(const char *user, kdp_session *sess);

/*
 * Try every vault user with every candidate passphrase. Returns 0 on first match.
 */
int auth_try_unlock_any(kdp_session *sess);

/* Prompt for USER's passphrase, showing the stored hint if any. */
int auth_prompt_passphrase(const vault *v, char *buf, size_t buflen);

/*
 * Unlock USER: reuse matching session, else try remembered/candidates, else
 * optional interactive prompt (empty passphrase allowed). Creates passphrase
 * on new vault when prompting. Returns 0 on success.
 */
int auth_unlock(const char *user, kdp_session *sess, int allow_prompt);

#endif /* AUTH_H */
