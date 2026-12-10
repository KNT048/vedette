-- +goose Up
-- A person's mitigation is checked on the services it is about (findings M-3c):
--   mitigation_ports  on a mitigated finding, the TCP ports a network scan read its line on when the person marked it, as JSON
--                     {"at": the mark's resolved_at, "ports": [22, 443]} ("ports": [] when the line was read on no port then).
--                     NULL: not taken yet; the next match takes them from the line's readings at or before the mark.
-- Added plain, so a rollback stays safe: an older build's mark again keeps another mark's ports, which this build reads as not taken
-- ("at" is not resolved_at). Forward-only: there is no Down section.
ALTER TABLE fnd_finding ADD COLUMN mitigation_ports TEXT;
