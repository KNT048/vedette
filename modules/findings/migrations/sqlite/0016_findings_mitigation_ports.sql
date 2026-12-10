-- +goose Up
-- A person's mitigation is checked on the services it is about (findings M-3c):
--   mitigation_ports     on a mitigated finding, the TCP ports a network scan read its line on when the person marked it ("22,443"),
--                        "" when no port was known then (the line read on no port, or only by the device's own list: any network
--                        reading after the mark counts then, as before).
--   mitigation_ports_at  the mark they were taken at (its resolved_at); another mark takes them again.
-- Both NULL: not taken (an older build's mark, or the device could not be read): any network reading after the mark counts.
-- Added plain, so a rollback stays safe: an older build's mark again keeps another mark's ports, which this build reads as not taken
-- (mitigation_ports_at is not resolved_at). Forward-only: there is no Down section.
ALTER TABLE fnd_finding ADD COLUMN mitigation_ports TEXT;
ALTER TABLE fnd_finding ADD COLUMN mitigation_ports_at TEXT;
