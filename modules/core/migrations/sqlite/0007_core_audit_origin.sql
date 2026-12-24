-- +goose Up
-- Where an audited action came from (core/audit Origin): the address, the way in and the session. A run keeps the origin of
-- who asked for it. All NULL on older rows, and left out of their hash. An older build ignores the columns. Forward-only.

ALTER TABLE core_audit ADD COLUMN ip TEXT;
ALTER TABLE core_audit ADD COLUMN via TEXT;
ALTER TABLE core_audit ADD COLUMN session TEXT;

ALTER TABLE core_run ADD COLUMN origin_ip TEXT;
ALTER TABLE core_run ADD COLUMN origin_via TEXT;
ALTER TABLE core_run ADD COLUMN origin_session TEXT;
