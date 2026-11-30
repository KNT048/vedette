-- +goose Up
-- feeds_cve.record_updated: the CVE record's own cveMetadata.dateUpdated, as the record reader last read it; NULL until a record was
-- read for the CVE (or when the record gives none). It moves only when the CVE Program's record changes, unlike `modified` (NVD's
-- lastModified, which also moves for NVD-only reasons such as CPE configuration and enrichment). Research shared between boxes is
-- compared by it. Filled by the record reader (a new recordReader revision fills it for the stored records from their copies, with no
-- download). Plain column (a CHECK on an added column makes a release unsafe to roll back); the record reader writes it only through
-- store.FormatTS. Add-only: a release before it never reads it.
ALTER TABLE feeds_cve ADD COLUMN record_updated TEXT;
