-- +goose Up
-- Red Hat Enterprise Linux and its rebuilds (Rocky Linux, AlmaLinux) get fixed versions from OSV.dev's Red Hat and AlmaLinux files:
-- their rows carry distro 'rhel'. The distro CHECK of feeds_distro_fix lists every value, so the table is rebuilt with the standard
-- SQLite rebuild (same columns, foreign key and CHECKs; no trigger, view or foreign key refers to it) and its two indexes are made
-- again. One CVE can be fixed on several build lines of one rpm package (module streams, a rebase inside the release), so a row is
-- one fixed version: the primary key becomes a unique index with the fixed version (no fixed version for a status that names none).
-- alma_own marks a fix of AlmaLinux's own advisory (ALSA-YYYY:A...), a build AlmaLinux made itself: it speaks for AlmaLinux devices
-- only, never for Red Hat Enterprise Linux or Rocky Linux ones; every other row keeps the default 0.
-- Widening only: the previous release writes only values the new CHECK accepts, one row per release, package and CVE, with plain
-- INSERTs naming their columns (alma_own takes its default), so it still runs on this schema. Forward-only: there is no Down section.
CREATE TABLE feeds_distro_fix_new (
    source_id     TEXT    NOT NULL REFERENCES feeds_source (id) ON DELETE CASCADE,
    distro        TEXT    NOT NULL CHECK (distro IN ('ubuntu', 'debian', 'alpine', 'rhel')),
    release       TEXT    NOT NULL CHECK (length(release) BETWEEN 1 AND 8 AND release NOT GLOB '*[^0-9.]*'),
    package       TEXT    NOT NULL CHECK (length(package) BETWEEN 1 AND 100),
    cve           TEXT    NOT NULL CHECK (cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*' AND length(cve) <= 32),
    status        TEXT    NOT NULL CHECK (status IN ('fixed', 'not_affected', 'open')),
    fixed_version TEXT    CHECK ((status = 'fixed') = (fixed_version IS NOT NULL) AND (fixed_version IS NULL OR length(fixed_version) BETWEEN 1 AND 100)),
    pro           INTEGER NOT NULL DEFAULT 0 CHECK (pro IN (0, 1)),
    reason        TEXT    NOT NULL DEFAULT '',
    alma_own      INTEGER NOT NULL DEFAULT 0 CHECK (alma_own IN (0, 1))
);
INSERT INTO feeds_distro_fix_new (source_id, distro, release, package, cve, status, fixed_version, pro, reason)
SELECT source_id, distro, release, package, cve, status, fixed_version, pro, reason FROM feeds_distro_fix;
DROP TABLE feeds_distro_fix;
ALTER TABLE feeds_distro_fix_new RENAME TO feeds_distro_fix;
CREATE UNIQUE INDEX feeds_distro_fix_uq ON feeds_distro_fix (source_id, distro, release, package, cve, ifnull(fixed_version, ''));
CREATE INDEX feeds_distro_fix_cve_idx ON feeds_distro_fix (cve);
CREATE INDEX feeds_distro_fix_package_idx ON feeds_distro_fix (distro, package);
