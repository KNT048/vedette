-- +goose Up
-- The older CVEs of the devices' software (INV-34). feeds_cve_old names the catalogue CVEs kept only because a pass of the match
-- reached them: published before the reporting window, on no exploited list, no signal and no finding pins them. last_reached is the
-- last time a full pass over every device counted the CVE in its match set; the catalogue prune keeps a row for a week after that and
-- drops it after. feeds_old_scope names the products the last fill of that tier read the CVE Program's and NVD's whole lists for
-- (filled_at: the time it did), so a product the devices gained later is the one thing that asks for a new fill.
-- Additive: a release that does not know the tables ignores them; its own prune deletes the catalogue rows and the foreign key removes
-- the matching feeds_cve_old rows, which the next release reads as a tier to fill again. Forward-only: there is no Down section.
CREATE TABLE feeds_cve_old (
    cve          TEXT NOT NULL PRIMARY KEY REFERENCES feeds_cve (cve) ON DELETE CASCADE,
    last_reached TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE feeds_old_scope (
    name      TEXT NOT NULL PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 200),
    filled_at TEXT NOT NULL
) WITHOUT ROWID;
