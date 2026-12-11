-- +goose Up
-- When this box first stored the CVE in its catalogue (the row's first write; a CVE pruned from the catalogue and stored again starts
-- anew). findings reads it, with the publication day and the exploited lists' entries, as the time the CVE reached the box: a
-- distribution's rows of a CVE that reached the box after the distribution's last good pull are not on the box yet (DistroWant), so
-- that silence decides nothing. The rows stored before this column read as stored now: their CVE counts as reaching the box after
-- every pull until the next one. A plain column (a CHECK on an added column makes a rollback unsafe). Widening only: the previous
-- release names its columns in every INSERT, so it still runs on this schema. Forward-only: there is no Down section.
ALTER TABLE feeds_cve ADD COLUMN stored_at TEXT;
UPDATE feeds_cve SET stored_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now');
