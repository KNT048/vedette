-- name: InsertAudit :exec
INSERT INTO core_audit (id, prev_hash, hash, ts, user, action, target, detail, ip, via, session)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: LastAuditHash :one
SELECT hash FROM core_audit ORDER BY seq DESC LIMIT 1;

-- name: ListAuditAfter :many
SELECT seq, id, prev_hash, hash, ts, user, action, target, detail, ip, via, session
FROM core_audit
WHERE seq > ?
ORDER BY seq
LIMIT ?;

-- name: GetChainAnchor :one
SELECT chain, last_pruned_id, last_pruned_hash, pruned_at
FROM core_chain_anchor
WHERE chain = ?;

-- name: MaxAuditSeq :one
SELECT CAST(COALESCE(MAX(seq), 0) AS INTEGER) FROM core_audit;

-- The audit screen and its CSV export (GET /core/audit, /core/audit/export): newest first, keyset on seq
-- (seq < before_seq), every filter optional; the screen pages with skip_rows (the export reads with 0). The text filter is a case-insensitive substring over the
-- same columns the screen shows (the IP address included); lower() folds ASCII only. actions (",code,code,") are the actions whose label on the screen
-- holds the search text: a line of one of them matches too, since the screen shows the label and the table stores the code. The
-- group is the part of the action before the first dot. people, when set, leaves out the automatic lines: user "system" or "system:<part>".
-- name: ListAuditFiltered :many
SELECT seq, id, ts, user, action, target, detail, ip, via, session
FROM core_audit
WHERE seq < sqlc.arg('before_seq')
  AND (sqlc.narg('from_ts') IS NULL OR ts >= sqlc.narg('from_ts'))
  AND (sqlc.narg('to_ts') IS NULL OR ts <= sqlc.narg('to_ts'))
  AND (sqlc.narg('who') IS NULL OR user = sqlc.narg('who'))
  AND (sqlc.narg('ip') IS NULL OR ip = sqlc.narg('ip'))
  AND (sqlc.narg('act') IS NULL OR action = sqlc.narg('act'))
  AND (sqlc.narg('grp') IS NULL OR substr(action, 1, instr(action, '.') - 1) = sqlc.narg('grp'))
  AND (sqlc.narg('people') IS NULL OR (user <> 'system' AND substr(user, 1, 7) <> 'system:'))
  AND (sqlc.narg('needle') IS NULL OR instr(lower(action || ' ' || target || ' ' || COALESCE(detail, '') || ' ' || user || ' ' || COALESCE(ip, '')), sqlc.narg('needle')) > 0
       OR instr(COALESCE(sqlc.narg('actions'), ''), ',' || action || ',') > 0)
ORDER BY seq DESC
LIMIT sqlc.arg('max_rows') OFFSET sqlc.arg('skip_rows');

-- name: CountAuditFiltered :one
SELECT count(*)
FROM core_audit
WHERE seq <= sqlc.arg('upto_seq')
  AND (sqlc.narg('from_ts') IS NULL OR ts >= sqlc.narg('from_ts'))
  AND (sqlc.narg('to_ts') IS NULL OR ts <= sqlc.narg('to_ts'))
  AND (sqlc.narg('who') IS NULL OR user = sqlc.narg('who'))
  AND (sqlc.narg('ip') IS NULL OR ip = sqlc.narg('ip'))
  AND (sqlc.narg('act') IS NULL OR action = sqlc.narg('act'))
  AND (sqlc.narg('grp') IS NULL OR substr(action, 1, instr(action, '.') - 1) = sqlc.narg('grp'))
  AND (sqlc.narg('people') IS NULL OR (user <> 'system' AND substr(user, 1, 7) <> 'system:'))
  AND (sqlc.narg('needle') IS NULL OR instr(lower(action || ' ' || target || ' ' || COALESCE(detail, '') || ' ' || user || ' ' || COALESCE(ip, '')), sqlc.narg('needle')) > 0
       OR instr(COALESCE(sqlc.narg('actions'), ''), ',' || action || ',') > 0);

-- name: ListAuditUsers :many
SELECT DISTINCT user FROM core_audit ORDER BY user;

-- name: ListAuditGroups :many
SELECT DISTINCT substr(action, 1, instr(action, '.') - 1) AS grp FROM core_audit ORDER BY grp;

-- name: ListAuditIPs :many
SELECT DISTINCT CAST(ip AS TEXT) AS ip FROM core_audit WHERE ip IS NOT NULL ORDER BY ip;

-- name: ListAuditActions :many
SELECT DISTINCT action FROM core_audit ORDER BY action;

-- The first line of every (person, address) pair of these people: the screen marks a line that is a person's first from an
-- address, when the log already had them coming from another one.
-- name: ListAuditFirstSeen :many
SELECT user, CAST(ip AS TEXT) AS ip, CAST(MIN(seq) AS INTEGER) AS first_seq
FROM core_audit
WHERE ip IS NOT NULL AND user IN (sqlc.slice('users'))
GROUP BY user, ip;
