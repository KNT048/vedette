-- name: InsertUser :exec
INSERT INTO core_user (id, name, email, role, password_hash, temp_password_expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetUserByEmail :one
SELECT id, name, email, role, password_hash, cred_version, twofa_method, disabled, created_at, last_login, temp_password_expires_at, sso_issuer, sso_subject
FROM core_user WHERE email = ?;

-- name: GetUserByID :one
SELECT id, name, email, role, password_hash, cred_version, twofa_method, disabled, created_at, last_login, temp_password_expires_at, sso_issuer, sso_subject
FROM core_user WHERE id = ?;

-- name: CountOtherActiveAdmins :one
-- Only administrators who sign in with a password count; an SSO administrator is locked out with the identity provider.
SELECT count(*) FROM core_user WHERE role = 'admin' AND disabled = 0 AND temp_password_expires_at IS NULL AND sso_issuer IS NULL AND id <> ?;

-- name: GetUserBySSO :one
SELECT id, name, email, role, password_hash, cred_version, twofa_method, disabled, created_at, last_login, temp_password_expires_at, sso_issuer, sso_subject
FROM core_user WHERE sso_issuer = ? AND sso_subject = ?;

-- name: InsertSSOUser :exec
INSERT INTO core_user (id, name, email, role, password_hash, created_at, sso_issuer, sso_subject)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: RelinkSSOUser :execrows
UPDATE core_user SET sso_issuer = ?, sso_subject = ? WHERE id = ? AND sso_issuer IS NOT NULL;

-- name: CountSSOUsers :one
SELECT count(*) FROM core_user WHERE sso_issuer IS NOT NULL;

-- name: UpdateUserPassword :execrows
UPDATE core_user SET password_hash = ?, temp_password_expires_at = ?, cred_version = cred_version + 1 WHERE id = ?;

-- name: UpdateUserRole :execrows
UPDATE core_user SET role = ? WHERE id = ?;

-- name: UpdateUserDisabled :execrows
UPDATE core_user SET disabled = ? WHERE id = ?;

-- name: UpdateUserLastLogin :exec
UPDATE core_user SET last_login = ? WHERE id = ?;

-- name: UpdateUserTwofaMethod :execrows
UPDATE core_user SET twofa_method = ? WHERE id = ?;

-- name: EnableUserTwofaMethod :execrows
UPDATE core_user SET twofa_method = ? WHERE id = ? AND twofa_method IS NULL;

-- name: RehashUserPassword :execrows
UPDATE core_user SET password_hash = ? WHERE id = ? AND cred_version = ?;

-- name: ChangeUserPassword :execrows
UPDATE core_user SET password_hash = ?, temp_password_expires_at = NULL, cred_version = cred_version + 1 WHERE id = ? AND cred_version = ?;

-- name: UpsertTotp :exec
INSERT INTO core_user_totp (user_id, secret_id, confirmed, last_step, created_at)
VALUES (?, ?, 0, NULL, ?)
ON CONFLICT (user_id) DO UPDATE SET secret_id = excluded.secret_id, confirmed = 0, last_step = NULL, created_at = excluded.created_at;

-- name: GetTotp :one
SELECT user_id, secret_id, confirmed, last_step, created_at
FROM core_user_totp
WHERE user_id = ?;

-- name: ConfirmTotp :execrows
UPDATE core_user_totp SET confirmed = 1, last_step = ? WHERE user_id = ? AND confirmed = 0;

-- name: AdvanceTotpStep :execrows
UPDATE core_user_totp SET last_step = ?
WHERE user_id = ? AND confirmed = 1 AND (last_step IS NULL OR last_step < ?);

-- name: DeleteTotp :exec
DELETE FROM core_user_totp WHERE user_id = ?;

-- name: UpsertEmailCode :exec
INSERT INTO core_email_code (user_id, code_hash, expires_at, tries, sent_at)
VALUES (?, ?, ?, 0, ?)
ON CONFLICT (user_id) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at, tries = 0, sent_at = excluded.sent_at;

-- name: GetEmailCode :one
SELECT user_id, code_hash, expires_at, tries, sent_at FROM core_email_code WHERE user_id = ?;

-- name: DeleteEmailCode :exec
DELETE FROM core_email_code WHERE user_id = ?;

-- name: DeleteEmailCodeIfHash :exec
DELETE FROM core_email_code WHERE user_id = ? AND code_hash = ?;

-- name: SetEmailCodeTries :exec
UPDATE core_email_code SET tries = ? WHERE user_id = ?;

-- name: InsertEmailCodeSend :exec
INSERT INTO core_email_code_send (user_id, sent_at, kind) VALUES (?, ?, ?);

-- name: DeleteEmailCodeSend :exec
DELETE FROM core_email_code_send WHERE user_id = ? AND sent_at = ?;

-- name: CountEmailCodeSendsSince :one
SELECT count(*) FROM core_email_code_send WHERE user_id = ? AND kind = ? AND sent_at > ?;

-- name: OldestEmailCodeSendSince :one
SELECT sent_at FROM core_email_code_send WHERE user_id = ? AND kind = ? AND sent_at > ? ORDER BY sent_at LIMIT 1;

-- name: PruneEmailCodeSends :exec
DELETE FROM core_email_code_send WHERE user_id = ? AND sent_at <= ?;

-- name: InsertSession :exec
INSERT INTO core_session (id, user_id, token_hash, csrf_hash, device, ip, started_at, last_seen, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetSessionByTokenHash :one
SELECT s.id, s.user_id, s.csrf_hash, s.started_at, s.last_seen, s.expires_at, s.revoked_at,
       u.email, u.role, u.disabled, u.temp_password_expires_at
FROM core_session s JOIN core_user u ON u.id = s.user_id
WHERE s.token_hash = ?;

-- name: GetLiveSession :one
SELECT id FROM core_session
WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ? AND last_seen > ?;

-- name: GetSessionClient :one
SELECT device, ip FROM core_session WHERE id = ? AND user_id = ?;

-- name: TouchSession :exec
UPDATE core_session SET last_seen = ? WHERE id = ? AND revoked_at IS NULL;

-- name: RevokeSession :execrows
UPDATE core_session SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL;

-- name: RevokeOtherSessions :execrows
UPDATE core_session SET revoked_at = ? WHERE user_id = ? AND id <> ? AND revoked_at IS NULL;

-- name: RevokeAllSessions :execrows
UPDATE core_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL;

-- name: RevokeSessionsStartedBy :execrows
UPDATE core_session SET revoked_at = sqlc.arg(revoked_at) WHERE revoked_at IS NULL AND started_at <= sqlc.arg(cutoff);

-- name: ListSessions :many
SELECT id, user_id, device, ip, started_at, last_seen, expires_at
FROM core_session
WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? AND last_seen > ?
ORDER BY started_at DESC, id;

-- name: GetChainHead :one
SELECT chain, last_hash, count, updated_at FROM core_chain_head WHERE chain = ?;

-- name: AdvanceChainHead :exec
INSERT INTO core_chain_head (chain, last_hash, count, updated_at)
VALUES (?, ?, 1, ?)
ON CONFLICT (chain) DO UPDATE SET last_hash = excluded.last_hash, count = core_chain_head.count + 1, updated_at = excluded.updated_at;

-- name: PruneSessions :execrows
DELETE FROM core_session WHERE expires_at < sqlc.arg(cutoff) OR revoked_at < sqlc.arg(cutoff) OR last_seen < sqlc.arg(cutoff);

-- name: PrunePendingTotp :many
DELETE FROM core_user_totp WHERE confirmed = 0 AND created_at < ? RETURNING secret_id;

-- name: PruneEmailCodes :execrows
DELETE FROM core_email_code WHERE expires_at < ?;

-- name: PruneOldEmailCodeSends :execrows
DELETE FROM core_email_code_send WHERE sent_at < ?;
