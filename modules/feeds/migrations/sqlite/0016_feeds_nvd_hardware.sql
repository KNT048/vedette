-- +goose Up
-- The hardware of NVD's "running on" condition of an affected row's configuration (an AND of the vulnerable operating system with
-- non-vulnerable hardware entries: "junos" on "srx300", "mx204"), as vendor:product of each hardware CPE. NULL: the row was written
-- before the reader kept it (it is not known whether NVD names hardware); '[]': NVD names none; '["*"]': more than the reader keeps.
-- Only NVD's rows carry it. A plain column (a CHECK on an added column makes a rollback unsafe): the module writes a JSON array of
-- names and reads any other value as '["*"]' (any device). Widening only: the previous release names its columns in every INSERT, so
-- it still runs on this schema. Forward-only: there is no Down section.
ALTER TABLE feeds_cve_range ADD COLUMN hardware TEXT;
