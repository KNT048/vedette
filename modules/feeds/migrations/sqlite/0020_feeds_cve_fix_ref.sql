-- +goose Up
-- feeds_cve.cna_fix_ref: 1 when the CVE record's own CNA tagged one of its references patch, vendor advisory or release notes, as
-- the record reader last read it; 0 until a record was read, for a record with no such reference, or a rejected one. The references
-- themselves (feeds_cve_ref) are the CNA's only while NVD has tagged none, so without this column the vendor's own word that it
-- shipped a fix is lost once NVD analyses the CVE (findings reads it as a fix known to exist: feeds FixReferenced). Written by the
-- record reader alone (a new recordReader revision fills it for the stored records from their copies, with no download). Add-only:
-- the previous release names its columns in every INSERT and never reads it, so it still runs on this schema. Forward-only: there
-- is no Down section.
ALTER TABLE feeds_cve ADD COLUMN cna_fix_ref INTEGER NOT NULL DEFAULT 0;
