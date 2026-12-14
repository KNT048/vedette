-- +goose Up
-- What each distribution file that states rows (ubuntu-osv, ubuntu-vex, debian-tracker) lists for each release, read whole at every pull
-- that parses the file: the CVEs it names for the release in any package and any status, as one blob (core/cveset: the sorted ids as
-- varint deltas), with how many and when the file's content was made (its Last-Modified, else the start of its download). The rows of
-- feeds_distro_fix and feeds_distro_triage are kept for the devices' packages only; this table is the whole file's word on which CVEs a
-- release has at all, so findings reads "the distribution lists the CVE for no package of the release" as a fact (findings INV-14).
-- Release '*' holds the CVEs of the file's entries the reader could not read: they count as listed in every release. Distro 'rhel' is
-- allowed for a Red Hat file to come (none writes it yet), so adding one needs no rebuild of the table. A pull that parses
-- the file replaces the source's rows in its own transaction; a pull answered "not modified" keeps them. The stored validators of those
-- three feeds are cleared, so the next pull of each downloads the file in full and writes its listing (a "not modified" answer would
-- leave the table empty until the file changes); the feeds module asks for that pull when it starts (askListingParse). A feed never
-- pulled has none to clear. A new table, and validators the previous release only reads to ask "not modified": it still runs on this
-- schema. Forward-only: there is no Down section.
CREATE TABLE feeds_distro_listed (
    source_id  TEXT    NOT NULL REFERENCES feeds_source (id) ON DELETE CASCADE,
    distro     TEXT    NOT NULL CHECK (distro IN ('ubuntu', 'debian', 'rhel')),
    release    TEXT    NOT NULL CHECK (release = '*' OR (length(release) BETWEEN 1 AND 8 AND release NOT GLOB '*[^0-9.]*')),
    cves       BLOB    NOT NULL CHECK (length(cves) BETWEEN 1 AND 8388608),
    cve_count  INTEGER NOT NULL CHECK (cve_count BETWEEN 0 AND 1000000),
    content_at TEXT    NOT NULL CHECK (content_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (source_id, distro, release)
);
UPDATE feeds_source SET etag = NULL, last_modified = NULL WHERE id IN ('ubuntu-osv', 'ubuntu-vex', 'debian-tracker');
