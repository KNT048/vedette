-- +goose Up
-- feeds_cve.cna_fix_ref: what the CVE record's own CNA states with the tags of its references, as the record reader last read it:
-- 2 when it tagged one patch or release notes (the fix, or the release that carries it), 1 when it tagged one vendor advisory and none
-- of those (an advisory may give a workaround only), 0 until a record was read, for a record with no such reference, or a rejected one.
-- The references themselves (feeds_cve_ref) are the CNA's only while NVD has tagged none, so without this column the vendor's own word
-- is lost once NVD analyses the CVE (findings reads it as a fix known to exist: feeds FixReferenced). Written by the record reader alone
-- (a new recordReader revision fills it for the stored records from their copies, with no download). A plain column (a CHECK on an
-- added column makes a rollback unsafe): the module writes only those values. Add-only: the previous release names its columns in
-- every INSERT and never reads it, so it still runs on this schema. Forward-only: there is no Down section.
ALTER TABLE feeds_cve ADD COLUMN cna_fix_ref INTEGER NOT NULL DEFAULT 0;
