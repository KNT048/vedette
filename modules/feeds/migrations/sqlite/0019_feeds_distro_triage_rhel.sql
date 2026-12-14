-- +goose Up
-- Red Hat's VEX documents state "under investigation" for a package of Red Hat Enterprise Linux 8 and 9 (and so for Rocky Linux and
-- AlmaLinux, which ship its packages): the feed keeps that word as a triage row of distro 'rhel', as Ubuntu's and Debian's feeds keep
-- theirs. The distro CHECK of feeds_distro_triage lists every value, so the table is rebuilt with the standard SQLite rebuild (same
-- columns, foreign key, CHECKs and index; no trigger, view or foreign key refers to it) and its index is made again.
-- Widening only: the previous release writes only values the new CHECK accepts, with plain INSERTs naming their columns, so it still
-- runs on this schema. It keeps no Red Hat triage row, so its first redhat-vex pull after a rollback removes them; until then it reads
-- them as it reads Ubuntu's (a Red Hat family build at a fixed release the triage sits beside stays affected for that time).
-- Forward-only: there is no Down section.
CREATE TABLE feeds_distro_triage_new (
    source_id TEXT NOT NULL REFERENCES feeds_source (id) ON DELETE CASCADE,
    distro    TEXT NOT NULL CHECK (distro IN ('ubuntu', 'debian', 'alpine', 'rhel')),
    release   TEXT NOT NULL CHECK (length(release) BETWEEN 1 AND 8 AND release NOT GLOB '*[^0-9.]*'),
    package   TEXT NOT NULL CHECK (length(package) BETWEEN 1 AND 100),
    cve       TEXT NOT NULL CHECK (cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*' AND length(cve) <= 32),
    PRIMARY KEY (source_id, distro, release, package, cve)
);
INSERT INTO feeds_distro_triage_new (source_id, distro, release, package, cve)
SELECT source_id, distro, release, package, cve FROM feeds_distro_triage;
DROP TABLE feeds_distro_triage;
ALTER TABLE feeds_distro_triage_new RENAME TO feeds_distro_triage;
CREATE INDEX feeds_distro_triage_cve_idx ON feeds_distro_triage (cve);
