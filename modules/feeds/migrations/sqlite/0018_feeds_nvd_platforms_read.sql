-- +goose Up
-- Whether NVD's row was written by a reader that keeps the whole "running on" condition of its configuration in platforms: 1 when it
-- was (every entry of the condition that is not an operating system or hardware, a negated entry and more systems than the reader keeps
-- show as a "*" entry of platforms), NULL for a row written before (its platforms may lack the condition's applications) and for the
-- CVE record's rows. Only NVD's rows carry it. A plain column (a CHECK on an added column makes a rollback unsafe): the module writes 1
-- and reads any other value as not read. Widening only: the previous release names its columns in every INSERT, so it still runs on
-- this schema. Forward-only: there is no Down section.
ALTER TABLE feeds_cve_range ADD COLUMN platforms_read INTEGER;
