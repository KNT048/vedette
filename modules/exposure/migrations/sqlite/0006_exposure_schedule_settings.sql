-- +goose Up
-- The checks of a target's automatic scans (its schedule exposure.target:<id> in core_schedule): which groups a run its schedule
-- started may send. exp_deep_setting stays the set of a scan a person starts, and keeps what belongs to the target for every scan
-- (the speed, the ports and web paths to skip, the report email). One row per target, removed with it; a row says nothing about
-- whether a schedule exists (core_schedule does). No row, or a value that cannot be read, is every group off, OpenVAS too.
-- dos, logins and data_change run in an automatic scan only with a stored confirmation of the current version (risk_ack_*: the
-- version, the sentence as shown, who and when; all four set or none). No DEFAULT on the groups: every writer says each one.
-- The rows written here keep what the automatic scans of the targets did before: no risky group (they never ran the disruptive
-- checks or the active web scan) and OpenVAS as their deep-scan settings say (on without a row). Add-only and forward-only: there
-- is no Down section.
CREATE TABLE exp_schedule_setting (
    target_id        TEXT    NOT NULL PRIMARY KEY REFERENCES exp_target (id) ON DELETE CASCADE,
    dos              INTEGER NOT NULL CHECK (dos IN (0, 1)),
    logins           INTEGER NOT NULL CHECK (logins IN (0, 1)),
    web_active       INTEGER NOT NULL CHECK (web_active IN (0, 1)),
    data_change      INTEGER NOT NULL CHECK (data_change IN (0, 1)),
    openvas          INTEGER NOT NULL CHECK (openvas IN (0, 1)),
    risk_ack_version TEXT    CHECK (risk_ack_version IS NULL OR length(risk_ack_version) BETWEEN 1 AND 40),
    risk_ack_text    TEXT    CHECK (risk_ack_text IS NULL OR length(risk_ack_text) BETWEEN 1 AND 4000),
    risk_ack_by      TEXT    CHECK (risk_ack_by IS NULL OR length(risk_ack_by) BETWEEN 1 AND 320),
    risk_ack_at      TEXT    CHECK (risk_ack_at IS NULL OR risk_ack_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    updated_at       TEXT    NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    updated_by       TEXT    NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 320),
    CHECK ((risk_ack_version IS NULL) = (risk_ack_text IS NULL) AND (risk_ack_text IS NULL) = (risk_ack_by IS NULL)
        AND (risk_ack_by IS NULL) = (risk_ack_at IS NULL))
) WITHOUT ROWID;
INSERT INTO exp_schedule_setting (target_id, dos, logins, web_active, data_change, openvas, updated_at, updated_by)
SELECT t.id, 0, 0, 0, 0, CASE WHEN d.target_id IS NULL THEN 1 WHEN d.openvas IS 1 THEN 1 ELSE 0 END,
       strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'system'
FROM exp_target t LEFT JOIN exp_deep_setting d ON d.target_id = t.id;
-- auto: the settings a run uses, decided when it is queued and kept with it: 1 for a run its schedule started (the automatic
-- checks), 0 for any other (the deep-scan settings). Its schedule can go before it starts (core_run.schedule_id is then cleared),
-- so the run never reads it from there. Written by createScanRun only; read as "IS 0" (manual), so NULL or any other value is the
-- automatic set, the narrower one. Plain, with no CHECK, so the release stays safe to roll back (validated in Go).
ALTER TABLE exp_scan ADD COLUMN auto INTEGER;
