-- CVE records read by an AI model (cve-readings.json, readings.go). feeds_reading is what the file in force states, per CVE, whether
-- or not the catalogue holds the CVE, so that one that enters it later has its reading without a new download. feeds_record_rejected
-- is the CVEs whose record the box last read as rejected, whether or not a reading of them is stored yet. feeds_reading_range is the affected ranges the record reader made of those entries. They are kept
-- apart from feeds_cve_range on purpose: a reader of the record's or NVD's rows (a complete list, the origin of a CVE's ranges, a
-- proof of "not affected") can never take a reading for one. Neither table references feeds_cve: every reader joins it.
-- New tables only: an older release never reads them. Forward-only: there is no Down section.
-- +goose Up
CREATE TABLE feeds_reading (
    cve      TEXT    NOT NULL PRIMARY KEY CHECK (length(cve) BETWEEN 9 AND 30),
    model    TEXT    NOT NULL CHECK (length(model) BETWEEN 2 AND 40),
    day      TEXT    NOT NULL CHECK (length(day) = 10),
    page     TEXT    NOT NULL DEFAULT '' CHECK (page = '' OR (page GLOB 'https://*' AND length(page) <= 400))
) WITHOUT ROWID;

CREATE TABLE feeds_record_rejected (
    cve TEXT NOT NULL PRIMARY KEY CHECK (length(cve) BETWEEN 9 AND 30)
) WITHOUT ROWID;

CREATE TABLE feeds_reading_range (
    id         INTEGER NOT NULL PRIMARY KEY,
    cve        TEXT    NOT NULL REFERENCES feeds_reading (cve) ON DELETE CASCADE,
    part       TEXT    NOT NULL CHECK (length(part) <= 1),
    vendor     TEXT    NOT NULL CHECK (length(vendor) <= 200),
    product    TEXT    NOT NULL CHECK (length(product) <= 200),
    cpe        TEXT    NOT NULL CHECK (cpe = '' OR (cpe GLOB 'cpe:2.3:*' AND length(cpe) <= 500)),
    start_incl TEXT    NOT NULL CHECK (length(start_incl) <= 100),
    start_excl TEXT    NOT NULL CHECK (length(start_excl) <= 100),
    end_incl   TEXT    NOT NULL CHECK (length(end_incl) <= 100),
    end_excl   TEXT    NOT NULL CHECK (length(end_excl) <= 100),
    -- the operating systems the entry is limited to (cvereadings System constants, joined by ","), '' for every system
    systems    TEXT    NOT NULL DEFAULT '' CHECK (length(systems) <= 100)
);
CREATE INDEX feeds_reading_range_cve_idx ON feeds_reading_range (cve);
CREATE INDEX feeds_reading_range_product_idx ON feeds_reading_range (vendor, product, cpe);
