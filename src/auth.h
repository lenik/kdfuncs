/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef AUTH_H
#define AUTH_H

#include "session.h"

#define AUTH_MAX_PASSPHRASES 64

/* Accumulate -p/--passphrase values (empty string allowed). */
int auth_add_passphrase(const char *passphrase);
int auth_passphrase_count(void);
const char *auth_passphrase_at(int i);

/*
 * Try candidate passphrases against USER. On match, fill and save session.
 * Returns 0 on success, -1 if none match.
 */
int auth_try_unlock(const char *user, kdp_session *sess);

/*
 * Try every vault user with every candidate passphrase. Returns 0 on first match.
 */
int auth_try_unlock_any(kdp_session *sess);

/*
 * Unlock USER: reuse matching session, else try candidates, else optional
 * interactive prompt (empty passphrase allowed). Creates passphrase on new vault
 * when prompting. Returns 0 on success.
 */
int auth_unlock(const char *user, kdp_session *sess, int allow_prompt);

#endif /* AUTH_H */
